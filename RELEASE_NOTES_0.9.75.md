> **Requires:** iOS 15.0 or later (Shortcuts actions: iOS 16). iOS 26 and iOS 27 up to 27.3 beta 1 use worse_query when the signature has an App Group, and hotd0g otherwise; iOS 15 to 18 and iOS 27.3 beta 2+ use hotd0g.
> **hotd0g needs:** no special entitlement, but the signature must have an application-identifier (needed at least on iOS 16 and 17): with TrollStore or TrollStore Lite, install **WQFiles-trollstore.tipa**, not WQFiles.ipa. On iOS 18 and iOS 27 it needs a FileProvider carrier. See [Signing: hotd0g](https://github.com/kolbicz/WQFiles#signing-hotd0g-ios-161718).


# Worse Query Files 0.9.75

App names and icons work again on the iOS 27.3 release. You can choose how far a search goes, including No Limit, and jump from a result to its folder. Deleting works in folders where only Rename did before. TrollStore users can update straight from the update banner.

## New

- **Search Limit (#114):** the search screen's ••• menu offers **1,000** (as before), **10,000**, **100,000** or **No Limit**. Picking a new limit runs the search again. Largest Files still lists the top 100 but looks through more files. When a search stops at the limit, its message points to this menu.
- **Show in Folder (#114):** long-press a search result, in List or Icons, and choose **Show in Folder**. Its folder opens, scrolled to the item, with the item highlighted. The menu also offers Share and Copy Path.
- **Update with TrollStore:** if you installed WQFiles-trollstore.tipa with TrollStore, tapping the update banner asks how to get the new version:
  - **Install with TrollStore** hands the release's .tipa to TrollStore. This needs **URL Scheme** turned on in TrollStore's settings; otherwise iOS opens the Magnifier app.
  - **Download in Browser** saves the .tipa so you can open it in TrollStore.
  
  On TrollStore Lite, the banner downloads the .tipa. Other installs still open the release page; SideStore and AltStore users who added the source get the update there.
- **Tap a tab again to scroll up:** on a tab's start screen, tapping its tab again scrolls to the top, as in Apple's apps.

## Fixed

- **iOS 27.3 release:** iOS 27.3 (24C69) stores app records in a new layout. Apps showed no names, install state or icons, and folders under Data showed only their UUIDs. All of these are back.
- **Delete failed where Rename worked:** on iOS 27, deleting some files, for example under /private/var/mobile/Library, failed with "Operation not permitted" even though hotd0g could open the folder. Delete now requests access to the folder and tries again, as Rename and Move already did. This includes files inside a folder that is being deleted.
- **App icons missing in the app switcher:** after WQ Files went to the background, its preview in the app switcher showed gray tiles, and the icons in Apps took a moment to reappear. Icons now stay loaded until iOS runs low on memory.
- **Apps menu jumped during a scan (#114):** while Apps measured sizes, an app's menu could jump as rows were re-sorted. It now stays at the row you tapped.
- **Gap above the Apps list:** on iOS 26 and 27, the line above the list was drawn as a band that covered the device line and left a blank gap, with no app count after a scan. It now sits right below the device line and scrolls with the list, as in the Cache Cleaner.
- **Quick Check jumped at launch:** during the access check at launch, the Quick Check card briefly took two lines and resized. Its title now stays the same, and the arrow turns while it checks (iOS 18+).

## Translations

- Everything new is translated in every language.

## Credit

jasonhe54 found why Delete failed where Rename worked and sent the fix ([#117](https://github.com/kolbicz/WQFiles/pull/117)). Bionicblood asked for the Search Limit and tested it ([#114](https://github.com/kolbicz/WQFiles/issues/114)).

Sandbox escapes: worse_query by forcequit ([@forcequitOS](https://x.com/forcequitOS)) and hotd0g by lost ([@lost_fnm](https://x.com/lost_fnm)), both GPL-3.0-or-later.
