program := 'a555mcp'
binary := 'dist/' + program

goos := if os() == 'macos' { 'darwin' } else { os() }
goarch := if arch() == 'aarch64' { 'arm64' } else if arch() == 'x86_64' { 'amd64' } else { arch() }

default:
    @just --list

build-all:
    goreleaser build --snapshot --clean

build os=goos arch=goarch output=binary:
    GOOS={{os}} GOARCH={{arch}} goreleaser build --snapshot --single-target --clean --output '{{output}}'

[positional-arguments]
run *args: build
    ./{{binary}} "$@"

test:
    go test -mod=vendor ./...

[script]
smoke: build
    set -eu
    help=$(./{{binary}})
    test "$help" = "$(./{{binary}} --help)"
    printf '%s\n' "$help" | grep -E '^  tui[[:space:]]'
    printf '%s\n' "$help" | grep -E '^  mallory[[:space:]]'
    printf '%s\n' "$help" | grep -E '^  serve[[:space:]]'
    printf '%s\n' "$help" | grep -E '^  inspect[[:space:]]'
    printf '%s\n' "$help" | grep -E '^  install[[:space:]]'
    printf '%s\n' "$help" | grep -F -- '--version'
    tui_help=$(./{{binary}} tui --help)
    printf '%s\n' "$tui_help" | grep -F -- '-c, --config'
    mallory_help=$(./{{binary}} mallory --help)
    printf '%s\n' "$mallory_help" | grep -F -- '--prompt'
    printf '%s\n' "$mallory_help" | grep -F -- '--exfil'
    serve_help=$(./{{binary}} serve --help)
    printf '%s\n' "$serve_help" | grep -F -- '--listen'
    printf '%s\n' "$serve_help" | grep -F -- '--allow-tool'
    ./{{binary}} inspect --help | grep -F -- 'inspect URL'
    ./{{binary}} --version | grep -F -- "$(git rev-parse HEAD)"
    if error=$(./{{binary}} tui 2>&1); then
        echo 'expected tui without a config to fail' >&2
        exit 1
    fi
    printf '%s\n' "$error" | grep -Ei '^Error:.*config'
    output=$(mktemp -d)
    trap 'rm -rf "$output"' EXIT
    ./{{binary}} install "$output"
    test -x "$output/{{program}}"
    cmp ./{{binary}} "$output/{{program}}"

build-image platform=goarch: (build 'linux' (platform) (binary + '-' + platform))
    docker build --platform 'linux/{{platform}}' --tag '{{program}}:local' .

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
