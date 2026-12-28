# Revive64

Runs old 32-bit iOS games on 64-bit iPhones. No jailbreak, no JIT.

Apple dropped 32-bit apps in iOS 11. This turns the game's ARM code into C, builds it for arm64, and fills in the old system calls it needs.

You need your own copy of the game. There are no game files here.

## Games

| Game | Folder | State |
| --- | --- | --- |
| Monster Pet Shop 1.3.2 | `app/mps` | Playable |

## Build

You need a Mac with Xcode, Python 3, and a decrypted IPA.

```sh
pip3 install capstone
./mk mps game.ipa
```

That gives you `out/mps.ipa` for iOS 16 and up. Sign it and install it.

For the simulator:

```sh
./mk mps game.ipa sim
```

## Monster Pet Shop

- Shop, eggs, feeding, bath and saves work
- Purchases, ads and online stuff are off
- It only saves after the tutorial, same as the original
- Breeding and most mini games still need testing

If it crashes, open an issue with `Documents/log.txt` from the app.

## Add a game

Make a folder in `app` with two files:

- `app.json` has the name, screen size and what to skip
- `fix.c` has the functions you replaced

Copy `app/mps` and start from there. Expect to add missing system calls in `rt`.

## License

GPL-3.0. If you share a changed version, share its code too.
