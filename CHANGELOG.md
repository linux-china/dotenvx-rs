<!-- Keep a Changelog guide -> https://keepachangelog.com -->

# Task Keeper Changelog

## [Unreleased]

## [0.4.35] - 2026-12-16

### Fixed

- Update ecies crate to `0.3.0`
- Fix bugs reported by LLM

## [0.4.34] - 2026-10-21

### Added

- Dependencies optimization
- Fix decrypt bugs because of double quote
- Fix some bugs reported by LLM

## [0.4.33] - 2026-09-05

### Added

- Add double quote for plain/encrypted value
- Remove key pair: `dotenvx keypair --remove xxxxx`
- Add `del` sub command to remove key from .env: `dotenvx del XXX`
- Add `SECRETSPEC_PROFILE` environment variable to specify the profile name

## [0.4.32] - 2026-08-29

### Added

- Update aes-gcm to 0.11.0
- Add double quote for public key value
- Adjust secret patterns for key name
- Don't encrypt key with `_PLAIN`

## [0.4.31] - 2026-05-25

### Added

- Update ecies to 0.2.11 with k256

## [0.4.30] - 2026-02-14

### Added

- Fix rotate command with the correct private key
- Add `DUCKDB__PARQUET__KEYNAME=xxx` for [Parquet Encryption](https://duckdb.org/docs/stable/data/parquet/encryption)
- Add `vDUCKDB__ENCRYPTED__MYDB=asdf@./data/encrypted.duckdb` for [Database Encryption](https://duckdb.org/docs/stable/sql/statements/attach#database-encryption)

```
# parquet encryption
DUCKDB__PARQUET__KEY256=01234567891123450123456789112345
#  database encryption
DUCKDB__ENCRYPTED__ACCOUNT=asdf@./data/encrypted.duckdb
# secret example for http client
DUCKDB__HTTP_SECRET=secret
DUCKDB__HTTP_SECRET__TYPE=http
DUCKDB__HTTP_SECRET__BEARER_TOKEN=xxxx
# secret example for quack
DUCKDB__QUACK01=secret
DUCKDB__QUACK01__TYPE=quack
DUCKDB__QUACK01__TOKEN=super_secret
```

## [0.4.29] - 2026-02-14

### Added

- Add `DUCKDB__PARQUET__KEYNAME=xxx` for [Parquet Encryption](https://duckdb.org/docs/stable/data/parquet/encryption)
- Fix rotate command with the correct private key

## [0.4.28] - 2025-12-05

### Added

- Add metadata support for private key: `12a457f{metadata}`

## [0.4.27] - 2025-11-08

### Fixed

- Use `PGPASSWORD` environment variable for `psql` shim to avoid password prompt
- Add `nats.spring.server` support for `nats` shim

## [0.4.26] - 2025-10-19

### Added

- Add lint support by dotenv-linter 4.0: `dotenvx lint`
- Display key pair by public key: `dotenvx kp <public_key>`

## [0.4.25] - 2025-10-07

### Added

- Add key-value from stdin for set sub command: `dotenvx set`
- Auto encrypt value by key name pattern:  `PASSWORD`, `SECRET`, `TOKEN`, `KEY`, `PRIVATE`, `CREDENTIAL`
- Add `dotenvx sync` to sync variables between .env files: for example to create `.env` file from example
  `dotenvx sync .env.example .env`

## [0.4.24] - 2025-09-24

### Added

- Enhance json support:
    * jsonc: `// dotenv.public.key: xxxxx`
    * json: a key named `dotenv.public.key` with string value, no matter where it is.

```json
{
  "metadata": {
    "dotenv.public.key": "02e8d78f0da7fc3b529d503edd933ed8cd"
  },
  "data": {
    "password": "encrypted:BODKXo7WSG++r5DmD/uUe3n3ZpGm2BnUUxWGgXpbTML7BLRFYg=="
  }
}
```

## [0.4.23] - 2025-09-23

### Added

- Add decrypt for any text file, such as XML, Toml, JSON etc.

```xml
<!-- dotenv.public.key: 02b4972559803fa3c2464e93858f80c3a4c86f046f725329f8975e007b393dc4f0 -->
<config>
    <password>encrypted:BNexEwjKwt87k9aEgaSng1JY6uW8OkwMYEF</password>
</config>
```

## [0.4.22] - 2025-09-19

### Added

- Add `.env.duckdb` support for `duckdb` shim: from current directory or its parent directories
- Add hints output for `duckdb` shim.

## [0.4.21] - 2025-09-17

### Added

Add duckdb shim support: env variables alike: `DUCKDB__<OBJ_NAME>__TYPE=xx`, and `DUCKDB__<OBJ_NAME>__VAR_NAME=xxxxx`

```shell
DUCKDB__S3_SECRET=secret
DUCKDB__S3_SECRET__TYPE=s3
DUCKDB__S3_SECRET__KEY_ID=encrypted:...
DUCKDB__S3_SECRET__SECRET=encrypted:...
```

Or you can attach encryption-database with:

```shell
DUCKDB__SECRET_DB=attach
DUCKDB__SECRET_DB__TYPE=duckdb
DUCKDB__SECRET_DB__URL=encrypted.db
DUCKDB__SECRET_DB__ENCRYPTION_KEY=123456
```

**Attention**: Please use double underscore `__` to separate the parts.

- DuckDB shim creation: `dotenvx link bin/duckdb`

## [0.4.19] - 2025-09-14

### Added

- Add inspection for sensitive keys with plain value in `dotenvx doctor`
- Add [mise](https://mise.jdx.dev/) integration with dotenvx in README.md
- Add default value for group (`global`) and name (`app`) with `dotenvx init --global` command

## [0.4.18] - 2025-09-11

### Added

- Add `group`,`name` and `profile` for `dotenvx kp --import` command
- Add `dotenvx decrypt --verify` to verify the signature of the .env file after decryption

## [0.4.17] - 2025-09-06

### Added

- Add `STELA_ENV` environment variable to specify the profile name: `NODE_ENV`, `RUN_ENV`, `APP_ENV`,
  `SPRING_PROFILES_ACTIVE`, `STELA_ENV`

### Fixed

- Add dotenvx header for `.env` if absent

## [0.4.15] - 2025-09-02

### Add

- Add completion command `dotenvx completion --shell <bash|zsh|fish|powershell>`

## [0.4.14] - 2025-08-30

### Add

- Add shim command for `mongosh`: get connection info from `MONGODB_URL`
- Add shim command for `python`: `dotenvx link .venv/bin/python`

## [0.4.13] - 2025-08-29

### Add

- Add link for uv python: `dotenvx link .venv/bin/python`
- Fixed no line break between header and variables when to encrypt a new `.env` file
- Find `.env` file recursively in the current directory and its parent directories.

## [0.4.12] - 2025-08-26

### Add

- Add link sub command to create symlink with dotenvx: `dotenvx link bin/lua`
- Add shim command for `mysql`: get connection info from `MYSQL_URL` or `DATABASE_URL`, `DB_USER`, `DB_PASSWORD`
- Add shim command for `psql`: get connection info from `POSTGRES_URL` or `DATABASE_URL`, `DB_USER`, `DB_PASSWORD`
- Add shim command for `redis-cli`: `REDIS_URL`

## [0.4.11] - 2025-08-26

### Add

- Clear clipboard after `dotenvx set <key> --clipboard`
- Add shim support: `ln -s dotenvx ./python3` to support python command with Dotenvx
- No error output for `dotenvx decrypt` if no `.env` file found.

## [0.4.10] - 2025-08-20

### Fixed

- New file format for `$HOME/.dotenvx/.env.keys.json`

## [0.4.9] - 2025-08-15

### Fixed

- Fix lib to load private key from `$HOME/.dotenvx/.env.keys.json`
- Make sure the private key compatible with 64 hex encoded string

## [0.4.8] - 2025-08-14

### Fixed

- Replace `# id:` with `# uuid:` in the front matter of .env files.
- Add front matter for .env file when running `dotenvx doctor`
- Add `path` field for `$HOME/.dotenvx/.env.keys.json`

## [0.4.4] - 2025-08-06

### Add

- Fix some bugs with Spring Boot support.
- add alias `kp` for `keypair` command

## [0.4.3] - 2025-08-04

dotenvx introduces `$HOME/.dotenvx/.env.keys.json` to manage key pairs globally, and avoids AI agents from accessing the
private key directly.

`application.properties` is now the first citizen for Spring Boot applications, and you can use
`dotenvx set --encrypt <Key> <Value>` to set the key-value pairs in the file.

### Added

- Add `dotenvx init --group <group_name> --name <app_name>` to add group and name for the .env files.
- Add global keys store `$HOME/.dotenvx/.env.keys.json` to manage key pairs.
- Add private key import: `dotenvx keypair --import`
- Add json dump for decryption: `dotenvx decrypt --dump`
- Add GoFr support: auto-detect `configs/.env`
- List all global keys: `dotenvx keypair --all`

## [0.4.2] - 2025-08-04

### Added

- Add unified `--format` for `dootenvx get` and `dotenvx decrypt`.
- Add totp support if value starts with `otpauth://totp`
- Add get value from clipboard for `dotenvx set <key> --clipboard`, and you can use `pbpaste | dotenvx set url -` too.
- Add  `dotenvx doctor` to check all .env files.
- Add new `mkey` binary executable to manage the personal credentials.

```
mkey: Effortlessly manage your credentials, just like using a master key

Usage: mkey [OPTIONS] [COMMAND]

Commands:
  set      Set a single credential
  get      Return a single credential
  encrypt  convert .env file(s) to encrypted .env file(s)
  decrypt  convert encrypted .env file(s) to plain .env file(s)
  ls       print all global .env files
```

### framework

- Add [gofr](https://gofr.dev/) support: create `configs/.env` with `dotenvx init` or `dotenvx set <Key> <Value>`
  commands.
- Add [Spring Boot](https://spring.io/projects/spring-boot/): `src/main/resources/application.properties` is first
  citizen now.

## [0.3.2] - 2025-07-29

### Added

- Add `dotenvx --no-color` to disable colored output, or use `NO_COLOR=1` environment variable
- Add `--all`, `--override` and `pretty-print` flags for `dotenvx get` sub command
- Add `-pp` flags for `dotenvx get` sub command to be compatible with `python-dotenv` library
- Add `dotenvx decrypt --dump` to decrypt the items from the .env file and output them to stdout as json format

`dotenvx decrypt --dump` is useful for the languages that have no dotenvx library, and you can construct the command and
execute it, and resolve the json output.

## [0.3.1] - 2025-07-28

### Added

- Add password confirm for `dotenvx --seal`
- Add `dotenvx encrypt --keys <keys>` to encrypt the specified keys in the .env file
- Add `dotenvx decrypt --keys <keys>` to decrypt the specified keys in the .env file
- Add  `application.properties` support for Spring Boot applications

```shell
$ dotenvx encrypt -f application.properties --keys spring.datasource.password
$ dotenvx decrypt -f application.properties --keys spring.datasource.password
```

`application.properties` example:

```properties
# ---
# uuid: 019853c1-92a5-7902-8a0c-13d9d55a0566
# ---

dotenv.public.key=02e8d78f0da7fc3b529d503edd933ed8cdc79dbe5fd5d9bd480f1e63a09905f3b3

# properties
nick=encrypted:BPodujYSdjsczRV7O2nkPPqbS9Q==
```

### Fixed

- Change `--encrypt`, `--plain` to flag for `dotenvx set` command
- Remove double quotes for public/private key's value (hex encoded) in the files

## [0.3.0] - 2025-07-27

### Added

- Add `dotenvx ls` table output to display more information about keys
- Add `dotenvx encrypt --sign` to add signature to the .env file
- Add `dotenvx verify` to verify the signature of the .env file
- Add `dotenvx --seal` and `dotenvx --unseal` to encrypt and decrypt `$HOME/.env.keys` file
- Add .env file spec to add front matter for metadata

```
# ---
# uuid: f7580ac5-0b24-4385-b3ff-819225b687f3
# name: input your name here
# group: demo
# sign: +1+y3Eio5OHPcp9xiP125qfXl/CX4Zuxhft91aW59WtTjZJoSDmFs4KPZ2nDop07VdYkE8vF2BWuUpneCU1xlA==
# ---
DOTENV_PUBLIC_KEY="02b4972559803fa3c2464e93858f80c3a4c86f046f725329f8975e007b393dc4f0"

# Environment variables. MAKE SURE to ENCRYPT them before committing to source control
HELLO=encrypted:BNexEwjKwt87k9aEgaSng1JY6uW8OkwMYEFTwEy/xyzDrQwQSDIUEXNlcwWi6rnvR1Q60G35NO4NWwhUYAaAON1LOnvMk+tJjTQJaM8DPeX2AJ8IzoTV44FLJsbOiMa77RLrnBv7

```

## [0.2.2] - 2025-07-25

### Added

- Add `dotenvx decrypt <value>` to decrypt the encrypted value and output it to stdout
- Add `dotenvx -c 'command'` to run command with injected environment variables, compatible with shell style.
- Add `dotenvx keypair --dump` to add public key to .env file and `DOTENV_PRIVATE_KEY` to `.env.keys` file
- Add compatible APIs from `dotenvy` crate
- Docs: add direnv integration
- Some minor improvements and bug fixes

## [0.2.1] - 2025-07-24

### Added

- Add `shell` and `homebrew` installer for Cargo dist
- Add homebrew formula for `dotenvx` CLI: `brew install linux-china/tap/dotenvx-rs`
- Add GitHub Actions workflow for `dotenvx` CLI installation

```yaml
jobs:
  dotenvx-demo:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: linux-china/setup-dotenvx@main
      - run: npm install
      - run: $HOME/.cargo/bin/dotenvx run -- node index.js
        env:
          DOTENV_PRIVATE_KEY: ${{ secrets.DOTENV_PRIVATE_KEY }}
```

## [0.2.0] - 2025-07-24

### Added

- Add `--profile <profile_name>` option as first citizen to manage different environments
- Add `dotenvx init --stdout` to generate key pair and print to stdout
- Add `dotenvx init --global` to generate `$HOME/.env.keys` for different global environments
- Add `dotenvx diff <keys>` to compare keys from all `.env.keys` files in the current directory
- Add `dotenvx decrypt --export` to decrypt dotenv file and export variables as shell script
- Add `.aiignore` file to ignore AI-generated files
- Add `dotenvx set <key> <value> --stdout` to output the key-value (encrypted) pair to stdout
- Add `dotenvx get <key> <encrypted_value>` to output the key-value (plain) pair to stdout
- Add validation for `dotenvx keypair` command to ensure the key pair is valid
- Add dotenvx CLI cheat sheet: https://cheatography.com/linux-china/cheat-sheets/dotenvx/

## [0.1.1] - 2025-07-23

### Added

- Initial version
- Add most commands from `dotenvx` Node.js CLI
- Add `init` sub command to create `.env` and `.env.keys` file
