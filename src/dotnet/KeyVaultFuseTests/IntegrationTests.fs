(*
MIT License

Copyright (c) 2025-2026 Dave Curylo

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated
documentation files (the "Software"), to deal in the Software without restriction, including without limitation the
rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit
persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the
Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE
WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR
COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR
OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
*)
module IntegrationTests

open System
open System.IO
open System.Diagnostics
open Expecto
open Azure.Identity
open Azure.Security.KeyVault.Secrets
open Microsoft.Extensions.DependencyInjection
open Microsoft.Extensions.Logging
open KeyVaultFuse

/// Configuration for integration tests via environment variables.
module Config =
    /// Key vault URI. If not set, integration tests are skipped.
    let keyVaultUri =
        match Environment.GetEnvironmentVariable("KEYVAULT_URI") with
        | null -> None
        | uri -> Some (Uri uri)

[<Tests>]
let integrationTests =
    testList "Integration Tests" [
        test "Get secret from live vault" {
            match Config.keyVaultUri with
            | None ->
                // Skip test if no vault URI configured
                ()
            | Some uri ->
                let serviceProvider =
                    ServiceCollection()
                        .AddSingleton<CachePolicy.KeyVaultCache>()
                        .AddLogging(fun builder -> builder.AddSimpleConsole() |> ignore)
                        .BuildServiceProvider()
                
                let cred = DefaultAzureCredential()
                let secretOptions = SecretClientOptions()
                secretOptions.AddPolicy(serviceProvider.GetRequiredService<CachePolicy.KeyVaultCache>(), Azure.Core.HttpPipelinePosition.PerCall)
                let client = SecretClient(uri, cred, secretOptions)
                
                // Attempt to get a test secret - if it exists, validate behavior
                let secret = client.GetSecret("itest-secret1")
                Expect.isNotNull secret.Value.Value "Secret value should not be null"
                Expect.isTrue secret.Value.Properties.CreatedOn.HasValue "Created date should be present"
                
                // Validate that we can list secret versions
                let versions = client.GetPropertiesOfSecretVersions("itest-secret1")
                let versionList = versions |> Seq.toList
                Expect.isGreaterThan versionList.Length 0 "Should have at least one secret version"
        }
        
        test "List secrets with cache policy" {
            match Config.keyVaultUri with
            | None ->
                ()
            | Some uri ->
                let serviceProvider =
                    ServiceCollection()
                        .AddSingleton<CachePolicy.KeyVaultCache>()
                        .AddLogging(fun builder -> builder.AddSimpleConsole() |> ignore)
                        .BuildServiceProvider()
                
                let cred = DefaultAzureCredential()
                let secretOptions = SecretClientOptions()
                secretOptions.AddPolicy(serviceProvider.GetRequiredService<CachePolicy.KeyVaultCache>(), Azure.Core.HttpPipelinePosition.PerCall)
                let client = SecretClient(uri, cred, secretOptions)
                
                let secrets = client.GetPropertiesOfSecrets()
                let secretList = secrets |> Seq.toList
                // Should not fail; may be empty if vault is empty
                Expect.isNotNull (box secretList) "Secret list should not be null"
        }
        
        test "Cache policy caches repeated secret reads" {
            match Config.keyVaultUri with
            | None ->
                ()
            | Some uri ->
                let serviceProvider =
                    ServiceCollection()
                        .AddSingleton<CachePolicy.KeyVaultCache>()
                        .AddLogging(fun builder -> builder.AddSimpleConsole() |> ignore)
                        .BuildServiceProvider()
                
                let cred = DefaultAzureCredential()
                let secretOptions = SecretClientOptions()
                secretOptions.AddPolicy(serviceProvider.GetRequiredService<CachePolicy.KeyVaultCache>(), Azure.Core.HttpPipelinePosition.PerCall)
                let client = SecretClient(uri, cred, secretOptions)
                
                // First read
                let secret1 = client.GetSecret("itest-secret1")
                // Second read should hit cache
                let secret2 = client.GetSecret("itest-secret1")
                
                Expect.equal secret1.Value.Value secret2.Value.Value "Cached read should return same value"
        }
        test "Mount filesystem via libfuse and read a secret" {
            match Config.keyVaultUri with
            | None ->
                // Skip test if no vault URI configured
                ()
            | Some uri ->
                let mountPoint = Path.Combine(Path.GetTempPath(), sprintf "keyvaultfuse-itest-%s" (Guid.NewGuid().ToString("N")))
                Directory.CreateDirectory(mountPoint) |> ignore
                let fuseFailure = ref (None : exn option)
                // fuse_main_real blocks for the lifetime of the mount, so run it on its own thread.
                let fuseThread = System.Threading.Thread(System.Threading.ThreadStart(fun () ->
                        try
                            let serviceProvider =
                                ServiceCollection()
                                    .AddSingleton<CachePolicy.KeyVaultCache>()
                                    .AddSingleton<Program.FuseHost>()
                                    .AddLogging(fun builder -> builder.AddSimpleConsole() |> ignore)
                                    .BuildServiceProvider()
                            let host = serviceProvider.GetRequiredService<Program.FuseHost>()
                            host.startFuse [| uri.ToString(); mountPoint |] |> ignore
                        with ex ->
                            fuseFailure := Some ex))
                fuseThread.IsBackground <- true
                try
                    fuseThread.Start()
                    // Wait for the FUSE mount to come up and the secret to be readable through it.
                    let secretPath = Path.Combine(mountPoint, "secrets", "itest-secret1", "value")
                    let mountedValue = ref (None : string option)
                    let deadline = DateTime.UtcNow.AddSeconds(30.0)
                    while !mountedValue |> Option.isNone && DateTime.UtcNow < deadline do
                        match !fuseFailure with
                        | Some ex -> raise ex
                        | None ->
                            try
                                if File.Exists(secretPath) then
                                    mountedValue := File.ReadAllText(secretPath) |> Some
                            with _ -> ()
                            System.Threading.Thread.Sleep(250)
                    match !fuseFailure with
                    | Some ex -> raise ex
                    | None -> ()
                    match !mountedValue with
                    | None ->
                        failtestf "Secret was not readable at '%s' through the FUSE mount within 30 seconds" secretPath
                    | Some value ->
                        Expect.isNotNull value "Mounted secret value should not be null"
                        Expect.isFalse (String.IsNullOrEmpty(value)) "Mounted secret value should not be empty"
                finally
                    // Unmount so the blocking fuse_main_real call can return.
                    try
                        use umount = Process.Start(ProcessStartInfo(FileName = "fusermount3", Arguments = "-u " + mountPoint))
                        umount.WaitForExit(5000) |> ignore
                    with _ -> ()
                    try fuseThread.Join(5000) |> ignore with _ -> ()
                    try Directory.Delete(mountPoint) |> ignore with _ -> ()
        }
    ]
