# Changelog

## [2.12.0](https://github.com/sigbit/mcp-auth-proxy/compare/v2.11.5...v2.12.0) (2026-12-31)


### Features

* add --log-client-ip flag to omit client IP from request logs ([#224](https://github.com/sigbit/mcp-auth-proxy/issues/224)) ([b862e65](https://github.com/sigbit/mcp-auth-proxy/commit/b862e656211c907483cf7d300413f7f136231fbf))


### Bug Fixes

* do not show configured values in help output ([#275](https://github.com/sigbit/mcp-auth-proxy/issues/275)) ([74c0cf8](https://github.com/sigbit/mcp-auth-proxy/commit/74c0cf84db04933e3fbdf8a309e4f8808c43750a))

## [2.11.5](https://github.com/sigbit/mcp-auth-proxy/compare/v2.11.4...v2.11.5) (2026-12-23)


### Bug Fixes

* **repository:** expire stored authorize requests ([#259](https://github.com/sigbit/mcp-auth-proxy/issues/259)) ([a45f2bb](https://github.com/sigbit/mcp-auth-proxy/commit/a45f2bb7c458f3801d74f7e94712a003f5ee65d6))

## [2.11.4](https://github.com/sigbit/mcp-auth-proxy/compare/v2.11.3...v2.11.4) (2026-12-23)


### Bug Fixes

* **idp:** validate OAuth request parameters ([#241](https://github.com/sigbit/mcp-auth-proxy/issues/241)) ([a2c8a7c](https://github.com/sigbit/mcp-auth-proxy/commit/a2c8a7c1df209c55d0976a8355fdd40f556103cf))

## [2.11.3](https://github.com/sigbit/mcp-auth-proxy/compare/v2.11.2...v2.11.3) (2026-12-18)


### Bug Fixes

* **oidc:** only match allowlists against a verified email claim ([#229](https://github.com/sigbit/mcp-auth-proxy/issues/229)) ([f8bf605](https://github.com/sigbit/mcp-auth-proxy/commit/f8bf605d32fd809f1515451225edd55a51b62f37))

## [2.11.2](https://github.com/sigbit/mcp-auth-proxy/compare/v2.11.1...v2.11.2) (2026-12-17)


### Bug Fixes

* **oidc:** derive PKCE verifier from state so multi-replica logins work ([#227](https://github.com/sigbit/mcp-auth-proxy/issues/227)) ([adbab39](https://github.com/sigbit/mcp-auth-proxy/commit/adbab39eb824bca4ba6489c1d50960335cb0b758))

## [2.11.1](https://github.com/sigbit/mcp-auth-proxy/compare/v2.11.0...v2.11.1) (2026-12-02)


### Bug Fixes

* **proxy:** strip client-supplied values for --proxy-headers ([#222](https://github.com/sigbit/mcp-auth-proxy/issues/222)) ([15dcd12](https://github.com/sigbit/mcp-auth-proxy/commit/15dcd124f95d05cded48f8b6f571ec580d173561))

## [2.11.0](https://github.com/sigbit/mcp-auth-proxy/compare/v2.10.6...v2.11.0) (2026-11-15)


### Features

* Add Subject claim to proxy logs ([#214](https://github.com/sigbit/mcp-auth-proxy/issues/214)) ([812b7db](https://github.com/sigbit/mcp-auth-proxy/commit/812b7db26f3c8a9f7ebdf69fb4a3d963f1c585cd))
* **idp:** allow custom consent page text ([#217](https://github.com/sigbit/mcp-auth-proxy/issues/217)) ([03a6502](https://github.com/sigbit/mcp-auth-proxy/commit/03a650277e5fb51a936aa9bb9583911eaa428e49))
* **oidc:** outbound PKCE + configurable prompt parameter ([#212](https://github.com/sigbit/mcp-auth-proxy/issues/212)) ([b8acdc8](https://github.com/sigbit/mcp-auth-proxy/commit/b8acdc8715cfcaf32edc5016854ab0f880f373e8))

## [2.10.6](https://github.com/sigbit/mcp-auth-proxy/compare/v2.10.5...v2.10.6) (2026-11-13)


### Bug Fixes

* **auth:** return 400 and hide internal errors on auth callback failures ([#211](https://github.com/sigbit/mcp-auth-proxy/issues/211)) ([8740631](https://github.com/sigbit/mcp-auth-proxy/commit/8740631ad149a231ef642df5fc4856a8ddfb7148))
* **idp:** stamp current signing key's kid on refreshed tokens ([#209](https://github.com/sigbit/mcp-auth-proxy/issues/209)) ([c83dfba](https://github.com/sigbit/mcp-auth-proxy/commit/c83dfba6df93fa3e6669f07b8c712397b4f4e67d))

## [2.10.5](https://github.com/sigbit/mcp-auth-proxy/compare/v2.10.4...v2.10.5) (2026-11-13)


### Bug Fixes

* keep each OAuth flow's state in its own cookie ([#208](https://github.com/sigbit/mcp-auth-proxy/issues/208)) ([03818a0](https://github.com/sigbit/mcp-auth-proxy/commit/03818a034db551c3261c07928cefc28d253cb753))
* **oauth:** detect refresh token reuse after the rotation grace period ([#197](https://github.com/sigbit/mcp-auth-proxy/issues/197)) ([7cb8b47](https://github.com/sigbit/mcp-auth-proxy/commit/7cb8b472a71e4e3364224b2285170de3e255a4ae))

## [2.10.4](https://github.com/sigbit/mcp-auth-proxy/compare/v2.10.3...v2.10.4) (2026-11-13)


### Bug Fixes

* **idp:** apply RFC 7591 §2 defaults to DCR registration response ([#206](https://github.com/sigbit/mcp-auth-proxy/issues/206)) ([557d2f7](https://github.com/sigbit/mcp-auth-proxy/commit/557d2f7daca02d10c25f7da47191432537444875))
* **idp:** replay authorize redirect for duplicate submissions ([#204](https://github.com/sigbit/mcp-auth-proxy/issues/204)) ([2913c8e](https://github.com/sigbit/mcp-auth-proxy/commit/2913c8ea139de111d693050fb5e8a6c5a4bdbe1c))
* preserve upstream tool schemas verbatim through the stdio→HTTP relay ([#179](https://github.com/sigbit/mcp-auth-proxy/issues/179)) ([47f26ac](https://github.com/sigbit/mcp-auth-proxy/commit/47f26ac45774e640bcf7849aed65604b441d1e4d))
* **proxy:** serve path-specific protected-resource metadata ([#190](https://github.com/sigbit/mcp-auth-proxy/issues/190)) ([2a89ef3](https://github.com/sigbit/mcp-auth-proxy/commit/2a89ef3e29537b58214a999aa89e160ee6d6f7b9))

## [2.10.3](https://github.com/sigbit/mcp-auth-proxy/compare/v2.10.2...v2.10.3) (2026-11-13)


### Bug Fixes

* **auth:** abort handler chain after login redirect in RequireAuth ([#199](https://github.com/sigbit/mcp-auth-proxy/issues/199)) ([1ce4a75](https://github.com/sigbit/mcp-auth-proxy/commit/1ce4a75e649c934f4c9e9bf20bd2df1f76c61a04)), closes [#196](https://github.com/sigbit/mcp-auth-proxy/issues/196)
* **docker:** ship Node 24 instead of EOL Node 18 from Debian bookworm ([#201](https://github.com/sigbit/mcp-auth-proxy/issues/201)) ([20a898f](https://github.com/sigbit/mcp-auth-proxy/commit/20a898f76af8eb4c6addf8279383cefb68413018))
* **idp:** require PKCE for all clients, validate DCR redirect URIs, show client on consent page ([#200](https://github.com/sigbit/mcp-auth-proxy/issues/200)) ([1d9705a](https://github.com/sigbit/mcp-auth-proxy/commit/1d9705ad036e3c9f11e4dc9baf756a8f249d29fb)), closes [#191](https://github.com/sigbit/mcp-auth-proxy/issues/191)
* redact credentials in panic request dumps ([#187](https://github.com/sigbit/mcp-auth-proxy/issues/187)) ([085c374](https://github.com/sigbit/mcp-auth-proxy/commit/085c374a7833926d35aea26eb374b523ee42109f))

## [2.10.2](https://github.com/sigbit/mcp-auth-proxy/compare/v2.10.1...v2.10.2) (2026-05-08)


### Bug Fixes

* harden OAuth security checks ([#160](https://github.com/sigbit/mcp-auth-proxy/issues/160)) ([594ae54](https://github.com/sigbit/mcp-auth-proxy/commit/594ae5415ad75c8fac6fa8cca3bf1330f366eae2))

## [2.10.1](https://github.com/sigbit/mcp-auth-proxy/compare/v2.10.0...v2.10.1) (2026-05-02)


### Miscellaneous Chores

* release 2.10.1 ([#156](https://github.com/sigbit/mcp-auth-proxy/issues/156)) ([d347751](https://github.com/sigbit/mcp-auth-proxy/commit/d347751e0d53c6337e08b024a57589b034aa1401))

## [2.10.0](https://github.com/sigbit/mcp-auth-proxy/compare/v2.9.1...v2.10.0) (2026-04-30)


### Features

* Support custom GitHub URLs ([#151](https://github.com/sigbit/mcp-auth-proxy/issues/151)) ([6e49998](https://github.com/sigbit/mcp-auth-proxy/commit/6e499986d4b739cbbd1fac1d8a31df9465dc7f12))

## [2.9.1](https://github.com/sigbit/mcp-auth-proxy/compare/v2.9.0...v2.9.1) (2026-04-25)


### Bug Fixes

* persist JWT session in storage so user identity survives token exchange ([#146](https://github.com/sigbit/mcp-auth-proxy/issues/146)) ([4004e4d](https://github.com/sigbit/mcp-auth-proxy/commit/4004e4d05b1658927229b36a97c25f0cb5749745))
* **proxy:** strip client-supplied header-mapping target headers ([#148](https://github.com/sigbit/mcp-auth-proxy/issues/148)) ([3d6e35c](https://github.com/sigbit/mcp-auth-proxy/commit/3d6e35c6621412f019078426e74dcb68cd91d2bb))

## [2.9.0](https://github.com/sigbit/mcp-auth-proxy/compare/v2.8.1...v2.9.0) (2026-04-16)


### Features

* add HEADER_MAPPING_BASE flag to control JWT claims source for HEADER_MAPPING ([#144](https://github.com/sigbit/mcp-auth-proxy/issues/144)) ([a43f4f4](https://github.com/sigbit/mcp-auth-proxy/commit/a43f4f4d430c3929f59aaaea7bc258efee357d12)), closes [#143](https://github.com/sigbit/mcp-auth-proxy/issues/143)

## [2.8.1](https://github.com/sigbit/mcp-auth-proxy/compare/v2.8.0...v2.8.1) (2026-04-13)


### Bug Fixes

* trim userinfo to mapped fields before storing in session cookie ([#141](https://github.com/sigbit/mcp-auth-proxy/issues/141)) ([683d79a](https://github.com/sigbit/mcp-auth-proxy/commit/683d79abf8c3a054ae611206ffb0fe543be87c69))
* use /v2 module path ([#139](https://github.com/sigbit/mcp-auth-proxy/issues/139)) ([fb2d63e](https://github.com/sigbit/mcp-auth-proxy/commit/fb2d63ebda0392a0678e0591a2cd902b04b982e8))

## [2.8.0](https://github.com/sigbit/mcp-auth-proxy/compare/v2.7.0...v2.8.0) (2026-04-03)


### Features

* forward authenticated user identity to upstream via headers ([#135](https://github.com/sigbit/mcp-auth-proxy/issues/135)) ([e847ed5](https://github.com/sigbit/mcp-auth-proxy/commit/e847ed5eec7b63110f1559b32356b67f5e3e1888)), closes [#130](https://github.com/sigbit/mcp-auth-proxy/issues/130)

## [2.7.0](https://github.com/sigbit/mcp-auth-proxy/compare/v2.6.1...v2.7.0) (2026-04-03)


### Features

* add unauthenticated /healthz endpoint for health checks ([#131](https://github.com/sigbit/mcp-auth-proxy/issues/131)) ([9803d0f](https://github.com/sigbit/mcp-auth-proxy/commit/9803d0fb3bc3e7c1bb915a01ce99495e02a27c53))


### Bug Fixes

* prevent panic on SSE reverse proxy when backend closes connection ([#128](https://github.com/sigbit/mcp-auth-proxy/issues/128)) ([76d1ac5](https://github.com/sigbit/mcp-auth-proxy/commit/76d1ac516899a763f75c8e015c3bfc08cb5a36b2))
* set JWT audience claim to external URL for RFC 8707 compliance ([#133](https://github.com/sigbit/mcp-auth-proxy/issues/133)) ([351305a](https://github.com/sigbit/mcp-auth-proxy/commit/351305a8bb6a34f3ce8f4b5444c7834c469e364c)), closes [#129](https://github.com/sigbit/mcp-auth-proxy/issues/129)

## [2.6.1](https://github.com/sigbit/mcp-auth-proxy/compare/v2.6.0...v2.6.1) (2026-03-18)


### Bug Fixes

* generate server-side OAuth state when client omits it ([#126](https://github.com/sigbit/mcp-auth-proxy/issues/126)) ([940e91e](https://github.com/sigbit/mcp-auth-proxy/commit/940e91e5979e3441cb590f2d706661bd7fdccf99))

## [2.6.0](https://github.com/sigbit/mcp-auth-proxy/compare/v2.5.4...v2.6.0) (2026-03-16)


### Features

* Add OIDC Attribute-Based Authorization ([#120](https://github.com/sigbit/mcp-auth-proxy/issues/120)) ([51b6e85](https://github.com/sigbit/mcp-auth-proxy/commit/51b6e85ff100a621e28720822908781b2561452d))
* support injecting cryptographic keys via env vars ([#119](https://github.com/sigbit/mcp-auth-proxy/issues/119)) ([ec9e857](https://github.com/sigbit/mcp-auth-proxy/commit/ec9e857c821e5b7cd1538f473427a366eefbc01f))


### Bug Fixes

* fix prettier formatting in oauth-setup.md ([#124](https://github.com/sigbit/mcp-auth-proxy/issues/124)) ([ef5731d](https://github.com/sigbit/mcp-auth-proxy/commit/ef5731dc8be1c2294b39f3eaabeb9f92df094689))
* normalize external URL with trailing slash per RFC 3986 ([#125](https://github.com/sigbit/mcp-auth-proxy/issues/125)) ([e377aa9](https://github.com/sigbit/mcp-auth-proxy/commit/e377aa9ed27b14a8f5d557512b1b9ad521e3fe35))

## [2.5.4](https://github.com/sigbit/mcp-auth-proxy/compare/v2.5.3...v2.5.4) (2026-03-03)


### Bug Fixes

* follow backend 307/308 redirects in transparent proxy ([#116](https://github.com/sigbit/mcp-auth-proxy/issues/116)) ([4546f40](https://github.com/sigbit/mcp-auth-proxy/commit/4546f407bba9e191bf6ffc08dac14d7baf8bbd9f))
* widen OAuth signature columns from VARCHAR(255) to VARCHAR(512) ([#117](https://github.com/sigbit/mcp-auth-proxy/issues/117)) ([68437b1](https://github.com/sigbit/mcp-auth-proxy/commit/68437b104fb7befd2671e92cf065ec40b3eba514)), closes [#111](https://github.com/sigbit/mcp-auth-proxy/issues/111)

## [2.5.3](https://github.com/sigbit/mcp-auth-proxy/compare/v2.5.2...v2.5.3) (2026-01-03)


### Bug Fixes

* send MCP initialize metadata for stdio backends ([#106](https://github.com/sigbit/mcp-auth-proxy/issues/106)) ([16de9cd](https://github.com/sigbit/mcp-auth-proxy/commit/16de9cd66e429fb27b0d8dbaacea99cdc9fd2730))

## [2.5.2](https://github.com/sigbit/mcp-auth-proxy/compare/v2.5.1...v2.5.2) (2025-12-04)


### Bug Fixes

* **docker:** update base image to golang:1.22-bookworm and switch to debian:bookworm-slim ([#98](https://github.com/sigbit/mcp-auth-proxy/issues/98)) ([dbeabda](https://github.com/sigbit/mcp-auth-proxy/commit/dbeabda6dfaa133e509ccacab6cb66ae10a44f2b))
* upgrade dependencies ([#100](https://github.com/sigbit/mcp-auth-proxy/issues/100)) ([8c1c8fd](https://github.com/sigbit/mcp-auth-proxy/commit/8c1c8fdc7dc36cc72087b7b06a8c1f2424607a2b))
* upgrade Go version to 1.25 in workflow files ([#101](https://github.com/sigbit/mcp-auth-proxy/issues/101)) ([3b869e9](https://github.com/sigbit/mcp-auth-proxy/commit/3b869e9136d2a67a8251b0e7b6fb611cc74241d9))

## [2.5.1](https://github.com/sigbit/mcp-auth-proxy/compare/v2.5.0...v2.5.1) (2025-12-04)


### Bug Fixes

* **idp:** replace hardcoded issuer with external URL in IDP router ([#96](https://github.com/sigbit/mcp-auth-proxy/issues/96)) ([a7dbccb](https://github.com/sigbit/mcp-auth-proxy/commit/a7dbccb687e4fb428320b0eae1111b902f749ffb))

## [2.5.0](https://github.com/sigbit/mcp-auth-proxy/compare/v2.4.0...v2.5.0) (2025-10-22)


### Features

* **tls:** add support for manual TLS certificate management and auto-reloading ([#90](https://github.com/sigbit/mcp-auth-proxy/issues/90)) ([f888826](https://github.com/sigbit/mcp-auth-proxy/commit/f888826c10c37b1eec698ce71a492fc2aadb96e9))

## [2.4.0](https://github.com/sigbit/mcp-auth-proxy/compare/v2.3.0...v2.4.0) (2025-10-22)


### Features

* **repository:** add SQL repository support with multiple backends ([#88](https://github.com/sigbit/mcp-auth-proxy/issues/88)) ([e3699bd](https://github.com/sigbit/mcp-auth-proxy/commit/e3699bdd93f190173b420b3851a2d3cf1c670742))

## [2.3.0](https://github.com/sigbit/mcp-auth-proxy/compare/v2.2.0...v2.3.0) (2025-08-28)


### Features

* **auth:** add no-provider-auto-select flag to disable auto-redirect ([#80](https://github.com/sigbit/mcp-auth-proxy/issues/80)) ([128e1cc](https://github.com/sigbit/mcp-auth-proxy/commit/128e1ccabd7d64d50241e4746df5cc539f7e8c55))

## [2.2.0](https://github.com/sigbit/mcp-auth-proxy/compare/v2.1.0...v2.2.0) (2025-08-25)


### Features

* support glob patterns for OIDC allowed users ([#77](https://github.com/sigbit/mcp-auth-proxy/issues/77)) ([fe65156](https://github.com/sigbit/mcp-auth-proxy/commit/fe65156fa691199db1fa4c22684a5bbb229986f3))


### Bug Fixes

* replace context.Done() with Wait() in backend tests ([#75](https://github.com/sigbit/mcp-auth-proxy/issues/75)) ([47ed79f](https://github.com/sigbit/mcp-auth-proxy/commit/47ed79f5ccdbc14d3872f2ea3279a36b9e0ac698))

## [2.1.0](https://github.com/sigbit/mcp-auth-proxy/compare/v2.0.0...v2.1.0) (2025-08-24)


### Features

* refactor backend architecture with interface pattern and trusted proxy support ([#72](https://github.com/sigbit/mcp-auth-proxy/issues/72)) ([9d7f9d0](https://github.com/sigbit/mcp-auth-proxy/commit/9d7f9d0ac237a89ba898cabbd4da371a7d4b2be1))

## [2.0.0](https://github.com/sigbit/mcp-auth-proxy/compare/v1.3.2...v2.0.0) (2025-08-24)


### ⚠ BREAKING CHANGES

* Authorization interface changed from separate GetUserID/Authorization calls to combined Authorization method

### Features

* enhance OAuth providers with organization and workspace support ([#69](https://github.com/sigbit/mcp-auth-proxy/issues/69)) ([239f2b2](https://github.com/sigbit/mcp-auth-proxy/commit/239f2b26d934c64860fcefc0faf784bdf1aa067d))


### Bug Fixes

* improve Docker image tagging strategy for releases ([#70](https://github.com/sigbit/mcp-auth-proxy/issues/70)) ([37bbe8c](https://github.com/sigbit/mcp-auth-proxy/commit/37bbe8c85ff504291ffec9280e8bd504ea154b42))

## [1.3.2](https://github.com/sigbit/mcp-auth-proxy/compare/v1.3.1...v1.3.2) (2025-08-21)


### Bug Fixes

* resolve configuration merge conflicts and update documentation ([#58](https://github.com/sigbit/mcp-auth-proxy/issues/58)) ([76791f8](https://github.com/sigbit/mcp-auth-proxy/commit/76791f88bcd5cc244144c704a914e8581b73a189))

## [1.3.1](https://github.com/sigbit/mcp-auth-proxy/compare/v1.3.0...v1.3.1) (2025-08-21)


### Miscellaneous Chores

* release 1.3.1 ([e5885f8](https://github.com/sigbit/mcp-auth-proxy/commit/e5885f82df8da5ee7b079cc6fc25d6390b4395ea))

## [1.3.0](https://github.com/sigbit/mcp-auth-proxy/compare/v1.2.3...v1.3.0) (2025-08-20)


### Features

* add OIDC provider support ([#40](https://github.com/sigbit/mcp-auth-proxy/issues/40)) ([f8edabe](https://github.com/sigbit/mcp-auth-proxy/commit/f8edabe7692efd1c187885bc60a54bcfd697399d))
* improve error handling with custom error template ([#47](https://github.com/sigbit/mcp-auth-proxy/issues/47)) ([2ff3804](https://github.com/sigbit/mcp-auth-proxy/commit/2ff380490b31a0ab492b1ded0ecf6e9f30f1c082))
* improve session security with HttpOnly and MaxAge options ([#46](https://github.com/sigbit/mcp-auth-proxy/issues/46)) ([9038812](https://github.com/sigbit/mcp-auth-proxy/commit/9038812eb3a0c48a1afb7473faeb9533571787a8))


### Bug Fixes

* improve authentication flow and session handling ([#45](https://github.com/sigbit/mcp-auth-proxy/issues/45)) ([cd28916](https://github.com/sigbit/mcp-auth-proxy/commit/cd28916bf00e76677a56df77fd0344372a39da81))
* remove oauth2.AccessTypeOffline from AuthCodeURL calls ([#41](https://github.com/sigbit/mcp-auth-proxy/issues/41)) ([a2d0d88](https://github.com/sigbit/mcp-auth-proxy/commit/a2d0d8831d0d06b0fa49cf79ab4a36526747ed45))

## [1.2.3](https://github.com/sigbit/mcp-auth-proxy/compare/v1.2.2...v1.2.3) (2025-08-19)


### Bug Fixes

* improve KVS repository error handling ([#36](https://github.com/sigbit/mcp-auth-proxy/issues/36)) ([126ff82](https://github.com/sigbit/mcp-auth-proxy/commit/126ff82ee22fc485ae19bcbdf076e7a35f34fd78))
* improve KVS update method error handling ([#37](https://github.com/sigbit/mcp-auth-proxy/issues/37)) ([92eb5d4](https://github.com/sigbit/mcp-auth-proxy/commit/92eb5d4fa25f89d6d3c7bb1e3ea375b0fa5d8709))

## [1.2.2](https://github.com/sigbit/mcp-auth-proxy/compare/v1.2.1...v1.2.2) (2025-08-18)


### Bug Fixes

* implement OAuth CSRF protection with state validation ([#30](https://github.com/sigbit/mcp-auth-proxy/issues/30)) ([e1030ba](https://github.com/sigbit/mcp-auth-proxy/commit/e1030ba0b1e6a704bab415c32633700b46608fba))

## [1.2.1](https://github.com/sigbit/mcp-auth-proxy/compare/v1.2.0...v1.2.1) (2025-08-18)


### Bug Fixes

* improve proxy header handling and remove existing Authorization header ([#25](https://github.com/sigbit/mcp-auth-proxy/issues/25)) ([409b10e](https://github.com/sigbit/mcp-auth-proxy/commit/409b10e231238a332ff2efae828076ca6f8b98a2))

## [1.2.0](https://github.com/sigbit/mcp-auth-proxy/compare/v1.1.1...v1.2.0) (2025-08-18)


### Features

* add automatic TLS host detection and improve server lifecycle management ([#21](https://github.com/sigbit/mcp-auth-proxy/issues/21)) ([dc3c058](https://github.com/sigbit/mcp-auth-proxy/commit/dc3c05846ce3fb4460f0f82d8c8cf572be7f28ab))
* add support for stdio MCP servers ([#19](https://github.com/sigbit/mcp-auth-proxy/issues/19)) ([b159d26](https://github.com/sigbit/mcp-auth-proxy/commit/b159d26866c1e362dc074f11277e04c12b640a0e))


### Bug Fixes

* handle stderr properly in stdio MCP server execution ([#23](https://github.com/sigbit/mcp-auth-proxy/issues/23)) ([f972958](https://github.com/sigbit/mcp-auth-proxy/commit/f972958904cf55e3af637466e3c323e2c799260e))
* improve backend lifecycle management and error handling ([#24](https://github.com/sigbit/mcp-auth-proxy/issues/24)) ([4b5e828](https://github.com/sigbit/mcp-auth-proxy/commit/4b5e828cc9932fa41def32385d4fc20456ee588f))

## [1.1.1](https://github.com/sigbit/mcp-auth-proxy/compare/v1.1.0...v1.1.1) (2025-08-17)


### Bug Fixes

* simplify proxy header handling logic ([#15](https://github.com/sigbit/mcp-auth-proxy/issues/15)) ([cae3de3](https://github.com/sigbit/mcp-auth-proxy/commit/cae3de3e881230eb1c56f1241d0fa855444ac431))

## [1.1.0](https://github.com/sigbit/mcp-auth-proxy/compare/v1.0.0...v1.1.0) (2025-08-17)


### Features

* add PROXY_BEARER_TOKEN and PROXY_HEADERS options ([#13](https://github.com/sigbit/mcp-auth-proxy/issues/13)) ([abbbcf6](https://github.com/sigbit/mcp-auth-proxy/commit/abbbcf65a078335caae60b1ad00a5372ebedc3ab))

## [1.0.0](https://github.com/sigbit/mcp-auth-proxy/compare/v0.2.1...v1.0.0) (2025-08-17)


### ⚠ BREAKING CHANGES

* GLOBAL_SECRET environment variable and --global-secret flag are no longer supported. Secrets are now automatically generated and persisted.

### Features

* replace global secret parameter with auto-generated secret ([#6](https://github.com/sigbit/mcp-auth-proxy/issues/6)) ([05ccbb2](https://github.com/sigbit/mcp-auth-proxy/commit/05ccbb23f22b5a528faed558e6e242cda9f67849))


### Bug Fixes

* update release workflow permissions ([#8](https://github.com/sigbit/mcp-auth-proxy/issues/8)) ([2be8e5f](https://github.com/sigbit/mcp-auth-proxy/commit/2be8e5fccbe1cfcac69280b128f9ebecb2181d53))
