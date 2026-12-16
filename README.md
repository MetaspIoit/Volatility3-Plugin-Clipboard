# Clipboard plugin for Volatility 3

Recovers the Windows clipboard from a memory image. Volatility 3 does not include this.

Works on 32-bit and 64-bit Windows 7 through Windows 10, and on 64-bit Windows 11. You need Volatility 3.2.26 or newer.

## Setup

Copy `clipboard.py` into its own folder. Do not put it inside a `windows` folder.

```text
<PATH-TO-FOLDER>\
    clipboard.py
```

## Run

```text
vol -f <MEMORY-IMAGE> -p <PATH-TO-FOLDER> clipboard.Clipboard
```

`-p` is the plugin folder. It must come before `clipboard.Clipboard`.

To confirm Volatility sees the plugin:

```text
vol -p <PATH-TO-FOLDER> -h
```

## Options

```text
vol -f <MEMORY-IMAGE> -p <PATH-TO-FOLDER> clipboard.Clipboard --data-limit 64
vol -f <MEMORY-IMAGE> -p <PATH-TO-FOLDER> -o C:\cases\clip clipboard.Clipboard --dump
vol -f <MEMORY-IMAGE> -p <PATH-TO-FOLDER> clipboard.Clipboard --skip-remnants
```

- `--data-limit 64` shows 64 characters. Use `0` to show everything.
- `--dump` saves each clipboard object to a file. `-o` chooses the folder.
- `--skip-remnants` hides old clipboard data that is no longer in use.

## How to read the result

`State` tells you what the row is:

- `current` is on the clipboard now
- `empty` means that window station's clipboard was empty
- `remnant` is leftover data from an earlier copy
- `synthesized` is a format Windows builds from another format, such as plain text from Unicode text
- `unavailable` means the format was listed, but the bytes were not in memory

If you see `No window stations were found`, the live clipboard could not be located. Rows marked `remnant` are only pool leftovers and are not confirmed clipboard contents.

## Limits

- Win+V clipboard history is not recovered.
- Bitmap and other picture formats often show as `GDI handle` instead of the image itself.
- Custom format names are shown as a number, such as `Registered (0xc010)`.
