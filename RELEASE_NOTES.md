True Proxy 0.12.19

- X-Ray subscriptions now negotiate `X-HWID` automatically with any provider that requests device binding (`x-hwid-not-supported: true` or HWID placeholder responses), without relying on a hardcoded provider domain list. Plain subscriptions never receive `X-HWID`, and HWID is never forwarded across origin redirects.
- Fixed HWID response header precedence so `x-hwid-not-supported: true` is no longer misreported as a reached device limit when paired with `x-hwid-limit: true`.

Windows x64. WinDivert is bundled in the executable. The interception backend is experimental.

[![Made with Slint](https://raw.githubusercontent.com/duoxik/true-proxy/v0.12.19/docs/branding/slint-badge.png)](https://slint.dev)
