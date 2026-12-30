# Embedded QuickJS engine

`qjs-wasi-reactor.wasm` in this directory is a prebuilt third-party binary. It is embedded
into the Go binary by `engine.go`.

| | |
|---|---|
| Project | QuickJS-NG, <https://github.com/quickjs-ng/quickjs> |
| Release | v0.19.0, published 2026-12-23 |
| Asset | `qjs-wasi-reactor.wasm` |
| Downloaded from | <https://github.com/quickjs-ng/quickjs/releases/download/v0.19.0/qjs-wasi-reactor.wasm> |
| Size | 1,575,294 bytes |
| SHA-256 | `39f06eb93b348a223c22b0ad50f98497825ea19ded23bf19e0d0e1eded979bb2` |
| License | MIT, see `LICENSE.quickjs-ng` |

The digest matches the one GitHub publishes for the release asset. The file is used as
downloaded: it has not been rebuilt, patched, optimised or stripped.

`TestEngineDigest` fails if the file in this directory does not have that digest, so the
binary cannot change without the constant in `engine.go` and this file changing with it.

## Updating

1. Download the `qjs-wasi-reactor.wasm` asset of the new release.
2. Check its SHA-256 against the digest on the release page.
3. Replace the file, then update `EngineVersion`, `EngineSource` and `EngineSHA256` in
   `engine.go` and the table above.
4. Run `go test ./hosted/jsplugin/...`. `TestEngineExports` checks that every C function
   the binding calls is still exported with the signature the binding expects.

## What is used from it

The module imports 22 WASI preview 1 functions and nothing else. The binding calls the
exports listed in `usedExports` in `instance.go`. It never calls `qjs_init`,
`js_init_module_std`, `js_init_module_os`, `js_init_module_bjson` or
`js_std_add_helpers`, which is what keeps the `qjs:std`, `qjs:os` and `qjs:bjson` modules
and the `print`, `console` and `scriptArgs` globals out of every context.
