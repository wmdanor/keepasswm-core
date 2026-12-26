# KeePassWM Core

Shared Rust core library for [KeePassWM](https://github.com/wmdanor/keepasswm-desktop) (desktop) and [KeePassWM Android](https://github.com/wmdanor/keepasswm-android).

`keepasswm-core` is compiled directly into each app and called in-process through a small, versioned C ABI (`kpwm_core_call`, `kpwm_core_free`, `kpwm_core_version`). It grows one module at a time so shared business logic stays identical across desktop and Android.

## Companion Repositories

- Desktop app: [`wmdanor/keepasswm-desktop`](https://github.com/wmdanor/keepasswm-desktop)
- Android app: [`wmdanor/keepasswm-android`](https://github.com/wmdanor/keepasswm-android)
- Browser extension: [`wmdanor/keepasswm-extension`](https://github.com/wmdanor/keepasswm-extension)

## License

Licensed under the GNU General Public License v3.0 — see [LICENSE](LICENSE).
