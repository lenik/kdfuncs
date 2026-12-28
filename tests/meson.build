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
