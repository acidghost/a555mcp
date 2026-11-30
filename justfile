program := 'a555mcp'
binary := 'build/' + program

version := 'SNAPSHOT-'+`git describe --tags --always --dirty 2>/dev/null || printf 'unknown'`
commit_sha := `git rev-parse HEAD 2>/dev/null || printf 'unknown'`
build_time := `date -u '+%Y-%m-%d_%H:%M:%S'`

ldflags := '-s -w -X main.buildVersion='+version \
        +' -X main.buildCommit='+commit_sha \
        +' -X main.buildDate='+build_time

goos := if os() == 'macos' { 'darwin' } else { os() }
goarch := if arch() == 'aarch64' { 'arm64' } else if arch() == 'x86_64' { 'amd64' } else { arch() }

default:
    @just --list

build-all: (build 'darwin' 'arm64' (binary + '-darwin-arm64')) (build 'linux' 'arm64' (binary + '-linux-arm64')) (build 'linux' 'amd64' (binary + '-linux-amd64'))

build os=goos arch=goarch output=binary:
    CGO_ENABLED=0 GOOS={{os}} GOARCH={{arch}} go build -mod=vendor -ldflags '{{ldflags}}' -o '{{output}}' .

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
    version_output=$(./{{binary}} --version)
    for field in '{{version}}' '{{commit_sha}}' '{{build_time}}'; do
        printf '%s\n' "$version_output" | grep -F -- "$field"
    done
    if error=$(./{{binary}} tui 2>&1); then
        echo 'expected tui without a config to fail' >&2
        exit 1
    fi
    printf '%s\n' "$error" | grep -Ei '^Error:.*config'

vendor:
    go mod tidy
    go mod vendor

fmt:
    golangci-lint fmt

lint:
    golangci-lint run

clean:
    rm -rf build
