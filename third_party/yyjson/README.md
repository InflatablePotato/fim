# yyjson 0.13.0

Vendored without changes from <https://github.com/ibireme/yyjson>, tag `0.13.0`
(commit `6447536015f3d600f3d65323b10976103b337ca7`), under the MIT license in `LICENSE`.

| File | SHA-256 |
| --- | --- |
| `yyjson.c` | `d2d58ef0a3b2267862dc363832c4f3185fd375aea933d5d3419d1a940d6ece2e` |
| `yyjson.h` | `ef803cda5c06b8962face6dfa39c3284b3bcf3e73f4d7317664690cc779679ca` |
| `LICENSE` | `45e384d3d52c73cba3a64d6e6c25d47cd738cd8a55c30629e3201046eda62947` |

Do not use an older release: 0.12.0 and earlier have a stack buffer overflow
(GHSA-f4vc-345x-4mvm). `CMakeLists.txt` turns off the parts that FIM does not use. To update, replace
the three files and this table.
