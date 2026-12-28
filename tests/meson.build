kdf_test_sources = [
    'kdf_test.c',
    '../src/kdf.c',
    '../src/charset.c',
    '../src/strategy.c',
    '../src/bip39_words.c',
]

kdf_test = executable(
    'kdf_test',
    kdf_test_sources,
    include_directories: include_directories('../src'),
    dependencies: [dependency('libcrypto'), dependency('libargon2')],
    install: false,
)

test('kdf', kdf_test)

test('cli', find_program('sh'), args: [files('cli_test.sh'), kdp_exe], timeout: 120)

store_test = executable(
    'store_test',
    [
        'store_test.c',
        '../src/session.c',
        '../src/session_cache.c',
        '../src/vault.c',
        '../src/vault_key.c',
        '../src/vault_store.c',
        '../src/generate.c',
        '../src/util.c',
        '../src/clipboard.c',
        '../src/kdf.c',
        '../src/charset.c',
        '../src/strategy.c',
        '../src/bip39_words.c',
    ],
    include_directories: inc,
    dependencies: [bas_c_dep, libcrypto_dep, libargon2_dep],
    c_args: bas_args,
    install: false,
)
test('store', store_test, timeout: 60)

python3 = find_program('python3', required: false)
if python3.found()
    test('tui', python3, args: [files('tui_test.py'), kdp_exe], timeout: 120)
endif
