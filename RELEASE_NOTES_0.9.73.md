> **Requires:** iOS 15.0 or later (Shortcuts actions: iOS 16). iOS 26 and iOS 27 up to 27.3 beta 1 use worse_query when the signature has an App Group, and hotd0g otherwise; iOS 15 to 18 and iOS 27.3 beta 2+ use hotd0g.
> **hotd0g needs:** no special entitlement, but the signature must have an application-identifier (needed at least on iOS 16 and 17): with TrollStore or TrollStore Lite, install **WQFiles-trollstore.tipa**, not WQFiles.ipa. On iOS 18 and iOS 27 it needs a FileProvider carrier. See [Signing: hotd0g](https://github.com/kolbicz/WQFiles#signing-hotd0g-ios-161718).


# Worse Query Files 0.9.73

Folders can be shown as icons, pictures and videos get thumbnails, and search results can be selected to move or delete several at once. Files that iOS won't let you save now open read-only instead of failing at Save.

## New

- **Icons view:** in any folder, ••• › **List** or **Icons**. Icons is a grid of tiles with the same tap, long-press menu and Select as the list.
- **Thumbnails:** pictures and videos show a preview in the list, the grid and search results. On by default. Pictures over 40 MB keep their icon.
- **File kinds:** the list shows each file's kind, such as "JPEG image", between its size and date.
- **Select search results:** in **Search Inside Folders** and **Largest Files**, tap Select, then move or delete several results at once. Deleting works the same way as on a folder screen.

## Changed

- **Files iOS won't let you save open read-only (#101).** Before a viewer opens, WQ Files checks whether the file can be saved, without changing it. If it can't, the text, plist, hex and SQLite viewers open read-only, so an edit no longer fails only when you tap Save. The text and hex viewers say "read only" at the top.
- **Apps during a scan (#109):** tapping an app while a scan runs opens its sheet with **Open Data Folder** and **Copy Bundle ID**, instead of doing nothing. Back up, restore and clear become available when the scan is done. During a backup, restore or clear, taps still wait.
- **hotd0g setup comes to you (#107):** when hotd0g is the only route, other apps' folders fail and there is no carrier, the startup check opens **Set Up hotd0g Without iCloud** by itself, once per launch. Before, you had to find hotd0g Local Setup in Troubleshooting.
- **System Data and System Groups (#103)** are hidden when the signature has no App Group. Without one only hotd0g runs, and it can't reach those areas, so on iOS 27 they were offered but failed to open. A note about hotd0g is shown instead.

## Fixed

- **Apps, Cache Cleaner:** while a scan runs, the "Last scanned" line no longer shows the previous scan's date, which read like the running one's. It comes back with the old results if you pause.
- **Cache Cleaner:** with folders or files you added yourself in the list, the heading now says how many items there are, instead of counting them as apps and extensions.
- **Flow Home:** fixed a memory error in drawing the wave lines on the Flow cards.

## Translations

- The new **List**, **Icons** and **Thumbnails** options and the Apps scan note are translated in every language.

## Docs

- README: on iOS 27.2.1, Library opens in part (#101). hotd0g grants Library and Logs/CrashReporter, but Caches and Preferences are refused by both routes.

## Credit

Sandbox escapes: worse_query by forcequit ([@forcequitOS](https://x.com/forcequitOS)) and hotd0g by lost ([@lost_fnm](https://x.com/lost_fnm)), both GPL-3.0-or-later.
