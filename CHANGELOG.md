# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [semantic versioning](https://semver.org/). Syncloom is a public preview until 1.0.

## [0.8.0] - 2027-01-02

### Changed
- Version 0.8.0, built with core 0.8.0.

## [0.7.0] - 2027-01-01

### Changed
- Version 0.7.0, built with core 0.7.0.

## [0.6.2] - 2027-01-01

### Changed
- Version 0.6.2, built with core 0.6.2.

## [0.6.1] - 2027-01-01

### Added
- Live view of public link downloads: how many are running and how far each is (in memory only; nothing about the downloader).

## [0.6.0] - 2026-12-31

### Fixed
- Moving an item out of a shared folder is now reported to the people who saw it there.
- `/shared` returns the owner's username (`owner_name`).

## [0.5.0] - 2026-12-31

### Changed
- Version 0.5.0 with the other components; no change in behaviour.

## [0.4.2] - 2026-12-31

### Fixed
- No new folders, files or first uploads below a trashed folder (only the folder itself was checked before). Edits of existing files are still accepted.

## [0.4.0] - 2026-12-31

### Added
- Passkeys can be enrolled and used for sign-in, besides hardware security keys (`?passkey=true` on registration).
- Files that never received content are removed after 7 days.

### Changed
- Asking for missing chunks restarts the clean-up grace period of the chunks reported as present.

## [0.2.0] - 2026-12-15

### Added
- `GET /me` also returns `server_version`, so clients can show which server they talk to.
- Post-quantum sharing: `GET /users/{name}/pubkey` also returns `pq_public_key`; `POST /me/vault/pq` lets an existing account add it once; sealed share keys may be up to 2048 bytes (hybrid boxes are about 1.2 KB).

## [0.1.0] - 2026-11-02

First public preview.

### Added
- REST API and gRPC change feed (gRPC-Web for browsers) on axum and tonic.
- Accounts with mandatory second factor: any number of authenticator apps and security keys, recovery codes, admin 2FA reset. OIDC sign-in.
- Encrypted files with versions and trash, key/value namespaces with compare-and-set, shares, public links, quotas and an admin API.
- Retention jobs, Postgres metadata, blobs on a filesystem volume or an S3-compatible store.
- Docker image; the repository holds 32 integration tests.

### Known limits
- The S3 backend has not been tested against a real S3 store.
- Revoking a share does not rotate keys.
