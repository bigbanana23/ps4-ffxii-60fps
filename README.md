# FINAL FANTASY XII THE ZODIAC AGE (PS4): 60 FPS patch

Runs the PS4 version at 60 fps instead of 30, at normal game speed, and adds a frame rate choice to the game's own Config menu.

| | |
|---|---|
| Game | FINAL FANTASY XII THE ZODIAC AGE, US version, **CUSA05532** |
| Update | **1.08** (`01.08`); other regions and versions will not work |
| Patch version | 1.0 |
| Needs | A jailbroken console with a loader for GoldHEN-format XML patches |
| Tested on | PS5 only (see [Testing](#testing)) |

## Install

1. Install game update 1.08.
2. Copy [`CUSA05532.xml`](CUSA05532.xml) to your loader's patch folder. For GoldHEN that is `/data/GoldHEN/patches/xml/`. In PS5Upload, import the file as a patch for the game.
   If you already have a `CUSA05532.xml` there, keep a copy: this one replaces it.
3. Switch on the entry **60 FPS** and start the game.

To uninstall, switch the entry off or delete the file. The game itself is not changed on disk.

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

No crashes in any of these runs. The later parts were reached with completed saves, so **the story has not been played from start to finish** with the patch.

These runs used the same patch lines as this file, plus extra test-only entries (for example one that blocks autosaves).

**Not tested:** PS4 and PS4 Pro. The patch removes the 30 fps limit but does not make the game lighter to run, so a PS4 may not hold 60 fps. Reports are welcome.

## Known differences from the original

- **Chocobo rides:** the ride timer runs in real seconds. A 180-second ride lasts 180 seconds, against about 194 in the original.

If you find something that runs too fast or too slow, please open an issue. Say where in the game it happens, and whether it also happens with Frame Rate set to 30 FPS.

## How it works

Much of the PS4 game counts time in 30 fps steps. The PC version of the game already supports 60 fps, so this patch applies the PC version's timing method to the PS4 executable. The hooks check the menu setting and use either the 60 fps or the original timing. With 30 FPS selected, every changed place was checked to behave as in the unpatched game.

## Notes

- Keep a backup of your saves, as with any patch.
- You need your own copy of the game. No game files are included here.
- This is an unofficial fan project, not affiliated with or endorsed by Square Enix or Sony.

## License

[MIT](LICENSE), for the patch work in this repository. FINAL FANTASY XII belongs to Square Enix.
