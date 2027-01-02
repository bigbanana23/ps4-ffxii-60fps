# Source code

Everything needed to build the patch yourself. To only play, you do not need this folder: see the [main README](../README.md).

## Build

You need Python 3 and the original, fake-signed `eboot.bin` from your own copy of CUSA05532, update 1.08.

```
pip install -r requirements.txt
python make.py eboot.bin
```

A plain ELF made from `eboot.bin` works too, but then there is no `eboot.bin.bps`.

The assembler comes with the `ziglang` package. The results are in `out`, laid out like the main folder: the XML patch and the BPS files. With the versions in `requirements.txt` they are byte for byte the published ones; the script checks this and tells you.

The build writes the game's program and a patched copy of it into `build`. **These are game files: do not share them.** `.gitignore` keeps them out of the repository.

## What is where

| | |
|---|---|
| `src/edits.tsv`, `src/edits_extra.tsv` | the list of places: address in the PC version, address in the PS4 version, kind of change, the change, remarks |
| `src/caves.py` | assembly code for the places where changing a number is not enough |
| `src/switch.py` | the 30 / 60 FPS choice and its row in the Config menu |
| `src/build.py` | puts it all together, checks it against the program and writes the XML patch |
| `tools/cavebuild.py`, `tools/ps4elf.py`, `tools/unself.py` | file formats, copied from [ps4-patch-kit](https://github.com/bigbanana23/ps4-patch-kit) |
| `tools/mkbps.py` | writes the BPS files |

Kinds in the lists: `I` = a whole number in an instruction, `F` = a decimal constant, `C` = needs code in `caves.py`, `N` = no change needed, `X` = only exists on the PC. `build.py` uses `I`, `F` and `C`. PC addresses belong to `FFXII_TZA.exe` 1.0.4.0.

## How it works

The PC version runs its game logic 60 times a second and corrects everything that counts in 30 fps steps. The PS4 version has no such corrections, so this patch adds them at the matching places: numbers of frames are doubled, steps per frame are halved, and a few things run only on every second step.

Every change exists in two forms, 60 fps and original. `switch.py` keeps the constants of the chosen form in unused memory, and the added code checks the choice. When you change the setting, `SWITCH` swaps the constants at the next area load. The choice is one unused bit in the game's own settings, so it is stored in your save.

The added code sits in unused space at the end of the game's program. `build.py` stops if the original bytes are not as expected, if something jumps into the middle of a replaced piece, or if two changes overlap.

## Not included

- The working notes and the analysis scripts that matched the PC and PS4 programs. Some comments mention them (`analysis/...`).
- The test code and its scripts, such as the one that compares the 30 FPS setting with the original game.

## License

[MIT](../LICENSE), like the rest of this repository.
