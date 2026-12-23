# Changelog

All notable changes are recorded here by the release tooling.

## [2.0.4](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/compare/v2.0.3...v2.0.4) (2026-12-23)

### :repeat: Chores

* **deps:** update dependency phpstan/phpstan to ^2.4.1 ([022523b](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/commit/022523bb423e48e1a495b82f19a24388d879ddb7))

## [2.0.3](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/compare/v2.0.2...v2.0.3) (2026-12-21)

### :bug: Fixes

* **deps:** update dependency phpseclib/phpseclib to ^3.0.60 [security] ([d43c49e](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/commit/d43c49e3f51af6f90c18b7eceaed91a2cfcbd695))

### :repeat: Continuous Integrations

* GitHub token for the mirror from OpenBao ([b6e09b2](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/commit/b6e09b29b16cca6007b8719e916d6221783b8b82))

### :repeat: Chores

* **deps:** update lefthook hook images ([c73a305](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/commit/c73a3055517defd6804502b67acc8c76562c8f63))
* **deps:** update dependency registry.ole-hartwig.eu/devops/images/franken-php/ci to v3.4.143-8.5 ([bba13bc](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/commit/bba13bcc8bab27d093140dd58f11a08faf6e436b))

## [2.0.2](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/compare/v2.0.1...v2.0.2) (2026-12-14)

### :repeat: Chores

* **deps:** update dependency infection/infection to ^0.35.16 ([626b372](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/commit/626b3720de6993fcdd4cb3e90b8e7ea6be02cbe1))
* **deps:** update lefthook hook images ([f5a4778](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/commit/f5a4778be280a2ab94c3f6f857a2c39696383ec6))
* **deps:** update dependency registry.ole-hartwig.eu/devops/images/franken-php/ci to v3.4.77-8.5 ([b14532f](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/commit/b14532fa9450a6e9bace869183676df2cb1c3048))

## [2.0.1](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/compare/v2.0.0...v2.0.1) (2026-12-08)

### :repeat: Chores

* declare the optional DBAL Table symbol for the require checker ([4b4bdec](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/commit/4b4bdec2ff2eb69f8fa8bc3df13cddd04dab1e66))

## [2.0.0](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/compare/v1.3.5...v2.0.0) (2026-12-08)

### :boom: BREAKING CHANGES

* the public PHP API follows the 1.0 model. ServerConfiguration takes Scope objects and directSignIn/deviceSignIn flags; AccountToken and SessionToken become RefreshToken and AccessToken; PoppyStorage, ResourceGuard, SessionContext, BrowserSessions, FeedbackEndpoint and PoppyDocument changed; the Session and browser assertion verifiers are removed.

### :sparkles: Features

* implement Personal Agent Protocol 1.0 ([c7e9ab6](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/commit/c7e9ab64f56b19e50ff1798c189cd394c2743440))

### :repeat: Chores

* **deps:** update lefthook hook images ([1bf360a](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/commit/1bf360a807c6a54b82f8eb6ab8d8b96bc3514a35))

## [1.3.5](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/compare/v1.3.4...v1.3.5) (2026-12-05)

### :repeat: Chores

* **deps:** update dependency phpstan/phpstan to ^2.4.0 ([6f6e13c](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/commit/6f6e13cefadb11d18e0af9256900549e8ff2d0a3))

## [1.3.4](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/compare/v1.3.3...v1.3.4) (2026-12-02)

### :repeat: Chores

* **deps:** update dependency infection/infection to ^0.35.15 ([af7259f](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/commit/af7259fcd82eea8e65b06a439845518c13f920cc))

## [1.3.3](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/compare/v1.3.2...v1.3.3) (2026-11-30)

### :repeat: Chores

* **deps:** update dependency infection/infection to ^0.35.14 ([95d909a](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/commit/95d909a86688fd58279266d062e339c5ccdadf13))
* **deps:** update lefthook hook images ([46ba924](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/commit/46ba9246398264076b62255cc2ba3ead0f039b30))

## [1.3.2](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/compare/v1.3.1...v1.3.2) (2026-11-27)

### :repeat: Chores

* **deps:** update dependency nyholm/psr7 to ^1.8.3 ([ccf7ef2](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/commit/ccf7ef241fc9e3370df9d00978bd4030aa21e9f4))
* **deps:** update lefthook hook images ([fd23978](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/commit/fd23978b619f03e74cca9e8f5c646e0102a00286))

## [1.3.1](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/compare/v1.3.0...v1.3.1) (2026-11-20)

### :memo: Documentation

* **readme:** name the storage rule for withdrawing approved sign-ins ([6a1523d](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/commit/6a1523d65185cef915d7578c83fc470f8ef2d673))

### :repeat: Chores

* **deps:** update dependency phpstan/phpstan to ^2.3.7 ([15e6db1](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/commit/15e6db1afb5a012c9b6ffa69ad112fdb268ab0a1))

## [1.3.0](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/compare/v1.2.1...v1.3.0) (2026-11-18)

### :sparkles: Features

* **storage:** add conditional session sign-in and sign-in withdrawal ([34b0e7b](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/commit/34b0e7b4a51e2a5a685230cc8caf1c8b4130e0b9))

### :bug: Fixes

* **session:** keep a sign-out, the account binding and a usable Session under concurrency ([efa5d43](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/commit/efa5d435d387fb809d8717db471d67186bcde607))

## [1.2.1](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/compare/v1.2.0...v1.2.1) (2026-11-18)

### :bug: Fixes

* **http:** accept a host only in a form every parser reads alike ([e12d21a](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/commit/e12d21a1c94f96643e57bb284a8881d2a9019c2f))

### :memo: Documentation

* **readme:** name four more things the integration must get right ([8c1567e](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/commit/8c1567e40e429e41b2eab3f41b466fbf28297869))

## [1.2.0](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/compare/v1.1.8...v1.2.0) (2026-11-18)

### :sparkles: Features

* **storage:** add conditional device authorization transitions ([47478ff](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/commit/47478ff68d0572eafd3b176635b3872f841aa5a7))

### :bug: Fixes

* **device:** keep a concurrent approval when a poll writes ([210dd9c](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/commit/210dd9caa06326224f5a3b64090d1d3b54f70574))

## [1.1.8](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/compare/v1.1.7...v1.1.8) (2026-11-18)

### :repeat: Chores

* **deps:** update dependency infection/infection to ^0.35.12 ([53bb1e5](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/commit/53bb1e59228caf26113fec8bd2f59f1f90e39359))

## [1.1.7](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/compare/v1.1.6...v1.1.7) (2026-11-17)

### :bug: Fixes

* **composer:** point homepage at the package page ([0eb8f8e](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/commit/0eb8f8ee3df65d38c4c5de42a3b51bac3f1719ed))

## [1.1.6](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/compare/v1.1.5...v1.1.6) (2026-11-17)

### :repeat: Chores

* **deps:** update dependency phpstan/phpstan to ^2.3.6 ([36dbb70](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/commit/36dbb70e67b8b942b79757c2346b3504d48cd8a2))

## [1.1.5](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/compare/v1.1.4...v1.1.5) (2026-11-16)

### :repeat: Chores

* **deps:** update dependency infection/infection to ^0.35.11 ([8a86374](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/commit/8a863748c3b62c40e63b06fc1272047379a83d24))
* **deps:** update dependency registry.ole-hartwig.eu/devops/images/franken-php/ci to v3.2.246-8.5 ([784c141](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/commit/784c1413ef90863d9e208c7eb05fe73b81120e09))
* **deps:** update dependency registry.ole-hartwig.eu/devops/images/franken-php/ci to v3.2.173-8.5 ([b41c0fa](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/commit/b41c0fa5590650c96d6d5d06d1f81e06e9cb3a1a))
* **deps:** update dependency registry.ole-hartwig.eu/devops/images/franken-php/ci to v3.2.172-8.5 ([bfbad75](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/commit/bfbad75d067972cf2f7a6a17b214b4c9033ba136))
* **deps:** update dependency registry.ole-hartwig.eu/devops/images/franken-php/ci to v3.2.171-8.5 ([4dbee19](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/commit/4dbee1981fee3164a67fc4808f9e70c207ecff50))

## [1.1.4](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/compare/v1.1.3...v1.1.4) (2026-11-08)

### :repeat: Chores

* **deps:** update composer packages ([40516f8](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/commit/40516f8cd70740a9f2c92a43b0a671ce5b94b1cc))

## [1.1.3](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/compare/v1.1.2...v1.1.3) (2026-11-08)

### :white_check_mark: Tests

* **server:** allow the rounding second in the rate-limiter retry ([ad2560d](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/commit/ad2560d62487fd7236713b048a584c6d1df5ba5d))

### :repeat: Chores

* **repo-templates:** sync ([520d5f9](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/commit/520d5f902be7a10755928e457a846548e9149f71))

## [1.1.2](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/compare/v1.1.1...v1.1.2) (2026-10-28)

### :repeat: Continuous Integrations

* rely on the Packagist GitHub hook, no Packagist token ([130f0da](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/commit/130f0da1cda16301701a9aa8ca1c30a1c62b52a1))

### :repeat: Chores

* **deps:** update dependency phpstan/phpstan to ^2.3.3 ([9dc20e5](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/commit/9dc20e5006055b37fc32bfcc27389d39364220f2))

## [1.1.1](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/compare/v1.1.0...v1.1.1) (2026-10-27)

### :bug: Fixes

* **deps:** update composer packages ([ca6bcd9](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/commit/ca6bcd973b5555ce5d2f2f890caccdd6e3bb807c))

## [1.1.0](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/compare/v1.0.0...v1.1.0) (2026-10-27)

### :sparkles: Features

* tell integrations whether a browser's Session is still signed in ([1e9f732](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/commit/1e9f7324b72cfebc9893f91ffbcae4d5ac2d8a33))

## [1.0.0] (2026-10-27)

### :sparkles: Features

* DBAL storage, replay guard and feedback sink for every integration ([591a3aa](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/commit/591a3aa67ffe2011058189b3a590989c148cfd03))
* Personal Agent Protocol server core (draft 0.2) ([5b85a83](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/commit/5b85a838deed7160433f211e1bb41f493c835e78))

### :repeat: Chores

* scaffold repository from repo-templates ([521b28d](https://git.ole-hartwig.eu/ai-ready-platform/platform/poppy/commit/521b28d375e2190ddee02a2ddb261214b94b6407))

