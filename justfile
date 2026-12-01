program := 'a555mcp'

container_engine := 'docker'
container_registry := 'ghcr.io'
container_image := container_registry + '/acidghost/' + program

goos := if os() == 'macos' { 'darwin' } else { os() }
goarch := if arch() == 'aarch64' { 'arm64' } else if arch() == 'x86_64' { 'amd64' } else { arch() }
local_binary := 'dist' / program

default:
    @just --list

build-all:
    goreleaser build --snapshot --clean

build-image platform=goarch: (build 'linux' (platform) (local_binary + '-' + platform))
    {{container_engine}} build --platform 'linux/{{platform}}' -t '{{container_image}}' .

build os=goos arch=goarch output=local_binary:
    GOOS={{os}} GOARCH={{arch}} goreleaser build --snapshot --single-target --clean --output '{{output}}'

[positional-arguments]
run *args: build
    './{{local_binary}}' "$@"

test:
    go test -mod=vendor ./...

[script]
smoke: build
    set -eu
    help=$('./{{local_binary}}')
    test "$help" = "$('./{{local_binary}}' --help)"
    printf '%s\n' "$help" | grep -E '^  tui[[:space:]]'
    printf '%s\n' "$help" | grep -E '^  mallory[[:space:]]'
    printf '%s\n' "$help" | grep -E '^  serve[[:space:]]'
    printf '%s\n' "$help" | grep -E '^  inspect[[:space:]]'
    printf '%s\n' "$help" | grep -E '^  install[[:space:]]'
    printf '%s\n' "$help" | grep -F -- '--version'
    tui_help=$('./{{local_binary}}' tui --help)
    printf '%s\n' "$tui_help" | grep -F -- '-c, --config'
    mallory_help=$('./{{local_binary}}' mallory --help)
    printf '%s\n' "$mallory_help" | grep -F -- '--prompt'
    printf '%s\n' "$mallory_help" | grep -F -- '--exfil'
    serve_help=$('./{{local_binary}}' serve --help)
    printf '%s\n' "$serve_help" | grep -F -- '--listen'
    printf '%s\n' "$serve_help" | grep -F -- '--allow-tool'
    './{{local_binary}}' inspect --help | grep -F -- 'inspect URL'
    './{{local_binary}}' --version | grep -F -- "$(git rev-parse HEAD)"
    if error=$('./{{local_binary}}' tui 2>&1); then
        echo 'expected tui without a config to fail' >&2
        exit 1
    fi
    printf '%s\n' "$error" | grep -Ei '^Error:.*config'
    output=$(mktemp -d)
    trap 'rm -rf "$output"' EXIT
    './{{local_binary}}' install "$output"
    test -x "$output/{{program}}"
    cmp './{{local_binary}}' "$output/{{program}}"

release-check:
    goreleaser check

release-snapshot:
    goreleaser release --snapshot --clean --skip=publish

release:
    goreleaser release --clean

vendor:
    go mod tidy
    go mod vendor

fmt:
    golangci-lint fmt

lint:
    golangci-lint run

clean:
    rm -rf dist
