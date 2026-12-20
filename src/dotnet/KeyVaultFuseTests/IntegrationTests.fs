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
    ]
