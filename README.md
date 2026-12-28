# time-will-bill-macos-signing

Manual GitHub Actions workflow that builds, signs, notarizes, staples, and verifies Apple Silicon (`arm64`) macOS `.pkg` installers from public tags of [`forkcommons/time-will-bill`](https://github.com/forkcommons/time-will-bill).

```bash
gh workflow run macos-sign.yml -R scottconverse-apps/time-will-bill-macos-signing -f tag=v0.1.0
```
