import Foundation

/// Checks a pasted API key before it is saved to the Keychain: one free
/// request that lists models or describes the key. No screenshot, no prompt,
/// nothing billed. Each request goes to the company the key belongs to and
/// that the brain already talks to.
public enum KeyCheck {
    public enum Verdict: Equatable, Sendable {
        /// The company accepted the key.
        case valid
        /// The company accepted the key but is limiting it (quota or rate).
        case limited
        /// The company refused the key.
        case refused
        /// No answer we can trust (offline, a server error): the user decides.
        case unreachable

        /// Whether to save without asking again.
        public var saves: Bool { self == .valid || self == .limited }

        public var message: String {
            switch self {
            case .valid: return "Key checked and saved in the Keychain."
            case .limited: return "Key accepted and saved, but the company says it is over its limit or out of credit."
            case .refused: return "The company refused this key. Check it and paste it again."
            case .unreachable: return "Could not check the key (no connection?). Save it anyway, or try again."
            }
        }
    }

    /// The check request for a provider (BrainLaunch provider name), nil when
    /// it has no key to check.
    public static func request(provider: String, key: String) -> URLRequest? {
        let k = key.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !k.isEmpty else { return nil }
        func get(_ url: String, _ headers: [String: String]) -> URLRequest {
            var r = URLRequest(url: URL(string: url)!, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 10)
            r.httpMethod = "GET"
            for (h, v) in headers { r.setValue(v, forHTTPHeaderField: h) }
            return r
        }
        switch provider {
        case "OpenAI": return get("https://api.openai.com/v1/models", ["Authorization": "Bearer \(k)"])
        case "Anthropic":
            return get("https://api.anthropic.com/v1/models", ["x-api-key": k, "anthropic-version": "2023-06-01"])
        case "Gemini": return get("https://generativelanguage.googleapis.com/v1beta/models", ["x-goog-api-key": k])
        case "OpenRouter": return get("https://openrouter.ai/api/v1/key", ["Authorization": "Bearer \(k)"])
        case "DeepSeek": return get("https://api.deepseek.com/models", ["Authorization": "Bearer \(k)"])
        default: return nil
        }
    }

    /// The HTTP status of the check -> a verdict. nil = no response at all.
    public static func verdict(status: Int?) -> Verdict {
        guard let status else { return .unreachable }
        switch status {
        case 200..<300: return .valid
        case 401, 403: return .refused
        case 402, 429: return .limited
        case 400: return .refused  // Gemini answers 400 API_KEY_INVALID
        default: return .unreachable
        }
    }

    /// Runs the check. `send` is the network (URLSession in the app, a stub in tests).
    public static func check(provider: String, key: String,
                             send: (URLRequest) async -> Int?) async -> Verdict {
        guard let r = request(provider: provider, key: key) else { return .unreachable }
        return verdict(status: await send(r))
    }
}
