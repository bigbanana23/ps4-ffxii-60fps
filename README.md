# FINAL FANTASY XII THE ZODIAC AGE (PS4): 60 FPS patch

Runs the PS4 version at 60 fps instead of 30, at normal game speed, and adds a frame rate choice to the game's own Config menu.

| | |
|---|---|
| Game | FINAL FANTASY XII THE ZODIAC AGE, US version, **CUSA05532** |
| Update | **1.08** (`01.08`); other regions and versions will not work |
| Patch version | 1.1 (see [Changes](#changes)) |
| Needs | A jailbroken console, and either a loader for GoldHEN-format XML patches or a way to install a modified game |
| Tested on | PS5 only (see [Testing](#testing)) |

## Install

The patch comes in two forms with the same changes. **Use one of them, not both.**

| | XML patch | Executable patch |
|---|---|---|
| File | [`CUSA05532.xml`](CUSA05532.xml) | [`eboot.bin.bps`](executable/eboot.bin.bps) or [`eboot.elf.bps`](executable/eboot.elf.bps) |
| How it works | A patch loader applies it each time the game starts | You patch the game's program file once |
| Game files on disk | Not changed | `eboot.bin` is replaced |
| To remove it | Switch the entry off | Put the original `eboot.bin` back |
| Tested on a console | Yes, on PS5 | **No**, only checked on a PC |

If you are not sure, use the XML patch.

### Option 1: XML patch

1. Install game update 1.08.
2. Copy `CUSA05532.xml` to your loader's patch folder. For GoldHEN that is `/data/GoldHEN/patches/xml/`. In PS5Upload, import the file as a patch for the game.
   If you already have a `CUSA05532.xml` there, keep a copy: this one replaces it.
3. Switch on the entry **60 FPS** and start the game.

To uninstall, switch the entry off or delete the file.

### Option 2: Executable patch

You need the fake-signed (not encrypted) `eboot.bin` from your own copy of update 1.08, and a way to put the changed file back: a rebuilt update package, or a game folder you can edit.

1. Keep a copy of the original `eboot.bin`.
2. Apply `eboot.bin.bps` with a BPS patcher such as [Floating IPS](https://github.com/Alcaro/Flips) or [RomPatcher.js](https://www.marcrobledo.com/RomPatcher.js/).
3. Put the patched `eboot.bin` in place of the original. No patch loader is needed.

BPS patches carry checksums, so a patcher can refuse a file that does not match. Fake-signed files can differ between dumps even when the game code is the same. If yours is refused, unwrap it to a plain ELF, apply `eboot.elf.bps`, and sign the result again.

| File | SHA-256 before | SHA-256 after |
|---|---|---|
| `eboot.bin` | `18c22f7534c5ab388adfeae937b1923235df00bf7f93ca827aae0c41c4bb5a87` | `60b3a62c46e40c1aca3fb771f5af774f6d18494c05eb13bf7ecf8a5c59226164` |
| `eboot.elf` | `87642a2e8c5cfb7d9474daa456f1e5f9013ba8373abd36cdde8b93c599c4edf1` | `f716d23ca083269e90b937105878aa69e2c2e2bd83f9a28b2146684d64023b34` |

This form has not been started on a console yet. The check on a PC confirmed that both patches give exactly these files, and that the patched program holds the same changes as the XML patch.

## Frame rate setting

Open the Config menu and look for **DISPLAY > Frame Rate**: `60 FPS` (default) or `30 FPS`.

- A change takes effect **when the next area loads**, or when you load a save or start a new game.
- The choice is stored in your save. "Restore Defaults" sets it back to 60 FPS.
- You can also choose it on the settings page when starting a New Game.

## Testing

Tested on a PS5 with the PS5Upload patch loader, with frame rate logs from the console:

| What | Average fps | Lowest fps |
|---|---|---|
| 30 minutes of play without a break (walking, menus, map, area changes, fast mode) | 59.9 | 59.0 |
| Normal fights, a late boss, airship departure and landing, crystal teleport, shops | 59.9 | 59.0 |
| Final dungeon and all final bosses | 59.9 | 59.0 |
| Ending and credits (23 minutes) | 59.9 | 59.0 |

No crashes in any of these runs. They were made with versions before 1.1, which differs only in the few places listed under [Changes](#changes). The later parts were reached with completed saves, so **the story has not been played from start to finish** with the patch.

These runs used the same patch lines as the XML file, plus extra test-only entries (for example one that blocks autosaves).

Every magick (81), technick (24), Quickening (18) and Esper (13, with its normal and final attack) was used at least once with version 1.1 and once without the patch, timed inside the game, and the pictures were compared with recordings of the original wherever the target was on screen. The game ran at normal speed throughout and nothing crashed. Single actions end a fraction of a second earlier than in the original, by about the same amount whether they are short or long. Quickening chains and concurrences were not tested.

**Not tested:** PS4 and PS4 Pro. The patch removes the 30 fps limit but does not make the game lighter to run, so a PS4 may not hold 60 fps. Reports are welcome.

## Known differences from the original

- **Chocobo rides:** the ride timer starts at 180 and now counts real seconds, which is also how the PC version's code works. In the original PS4 game it ran about 7% slow, so a full ride there would last about 194 seconds (worked out from a short recording, not a full ride).

If you find something that runs too fast or too slow, please open an issue. Say where in the game it happens, and whether it also happens with Frame Rate set to 30 FPS.

## Changes

**1.1**
- Effect scripts of magicks, technicks, Quickenings and Espers that begin partway through a scene now start on the right frame. In 1.0 they started one frame late and could skip their first commands, so some effects looked slightly different from the original.
- Ruin Impendent (Basch's second Quickening): the glass is dark again when the picture shatters, as in the original. In 1.0 it was bright white.
- One small animation step that 1.0 had left at its 30 fps size is now halved.

If you use 1.0, replace the XML file, or apply the new BPS file to the original `eboot.bin` (not to a patched one).

**1.0**
- First release.

## How it works

Much of the PS4 game counts time in 30 fps steps. The PC version of the game already supports 60 fps, so this patch applies the PC version's timing method to the PS4 executable. The hooks check the menu setting and use either the 60 fps or the original timing. With 30 FPS selected, every changed place was checked to behave as in the unpatched game.

## Source code

The source and a script that builds these files from it are in the folder [`source`](source).

## Notes

- Keep a backup of your saves, as with any patch.
- You need your own copy of the game. No game files are included here.
- This is an unofficial fan project, not affiliated with or endorsed by Square Enix or Sony.

## License

[MIT](LICENSE), for the patch work in this repository. FINAL FANTASY XII belongs to Square Enix.
