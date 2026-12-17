import Foundation
import Testing
@testable import FreefallCore

/// The key check before saving: request shape and verdicts, with a stub network.
@Suite struct KeyCheckTests {
    @Test func everyKeyProviderHasAFreeCheckWithTheKeyInAHeader() throws {
        for p in BrainLaunch.providers where p.keyAccount != nil {
            let r = try #require(KeyCheck.request(provider: p.name, key: " sk-test \n"), "\(p.name) has no check")
            #expect(r.httpMethod == "GET")
            #expect(r.url?.scheme == "https")
            #expect(r.httpBody == nil)  // no prompt, no screenshot
            #expect(!(r.url?.absoluteString.contains("sk-test") ?? true), "\(p.name): key in the URL")
            let headers = r.allHTTPHeaderFields ?? [:]
            #expect(headers.values.contains { $0.hasSuffix("sk-test") }, "\(p.name): key not sent")
        }
        #expect(KeyCheck.request(provider: "Local", key: "x") == nil)
        #expect(KeyCheck.request(provider: "OpenAI", key: "   ") == nil)
    }

    @Test func verdicts() async {
        func check(_ status: Int?) async -> KeyCheck.Verdict {
            await KeyCheck.check(provider: "Anthropic", key: "k") { r in
                #expect(r.value(forHTTPHeaderField: "x-api-key") == "k")
                return status
            }
        }
        #expect(await check(200) == .valid)
        #expect(await check(401) == .refused)
        #expect(await check(403) == .refused)
        #expect(await check(429) == .limited)
        #expect(await check(402) == .limited)
        #expect(await check(500) == .unreachable)
        #expect(await check(nil) == .unreachable)  // offline
        #expect(KeyCheck.Verdict.valid.saves && KeyCheck.Verdict.limited.saves)
        #expect(!KeyCheck.Verdict.refused.saves && !KeyCheck.Verdict.unreachable.saves)
    }

    @Test func noRequestForAProviderWithoutKey() async {
        var sent = 0
        let v = await KeyCheck.check(provider: "Demo", key: "k") { _ in sent += 1; return 200 }
        #expect(v == .unreachable && sent == 0)
    }
}
