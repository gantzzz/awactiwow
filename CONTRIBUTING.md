# Contributing

To preserve sole intellectual-property ownership and licensing flexibility, **external code contributions (pull requests) are not accepted**.

Issue reports and protocol observations are welcome, provided they are kept in English and contain no third-party code, credentials, device or account identifiers, bond keys, logs, or raw captures.

Build and test locally with:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build
ctest --test-dir build --output-on-failure
python3 tools/bulletin_send.py selftest
```
