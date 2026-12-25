# PDF, image and sensor data

Three decoders that recognise the end of a known format. They report no field. If the end is there, they report the event `skipped` with the format and the length of the value, and the input is `Complete`. Otherwise it is `Malformed`, and the caller examines it as text.

The C++ sources are `ParserPDF.cc`, `ParserBinaryFile.cc` and `ParserKnownBenignSkipper.cc` in `components/security_apps/waap/waap_clib`. They report a field with a fixed name and an empty value instead of the event:

| Decoder | Event | Field in C++ |
|---|---|---|
| `PdfTail` | `Pdf` | `PDF` |
| `FileTail` | `File` and the type | `BinaryFileSkip` |
| `SensorData` | `SensorData` | `SENSOR_DATA` |

The end is looked for in the last bytes of the whole value, whatever the pieces are in which it arrives. Empty input is `Malformed`.

## PDF

Only the last 20 bytes are read, one after the other. The decoder looks for `%%EOF`:

- A byte that does not fit sets it back to the start, and this byte is not compared with the first `%`. So `%%%EOF` is not found.
- After `%%EOF`, only CR, LF, space and NUL may follow. Any other byte sets it back to the start and is compared again.

At the end, all of `%%EOF` must have been found.

| Input | Result |
|---|---|
| `%PDF-1.4 abc %%EOF`; the same and CR LF; the same and 15 LF; `abc%%EOF`; `%%EOF%%EOF` | skipped |
| `%PDF-1.4 abc %%EOF` and 16 LF; `%PDF-1.4 abc %%EOFx`; `%PDF-1.4 %%%EOF`; `%PDF-1.4` | `Malformed` |

The offset is the length of the input if no byte after `%%EOF` was wrong. For `%PDF-1.4 %%%EOF`, whose end has the wrong form, it is the end as well.

## Files

`detect_file` finds the type in the first bytes of a value:

| No. | Type | Header | End |
|---|---|---|---|
| 1 | PNG | `89 50 4E 47 0D 0A 1A 0A` | `49 45 4E 44 AE 42 60 82` |
| 2 | JPEG | `FF D8 FF` | `FF D9` |
| 3 | PDF | `%PDF-` | `%%EOF` |

- A value of less than 16 bytes has no type.
- For each type in this order, the start is looked for so that it lies completely in the first 64 bytes. The first type that is found decides, not the first place.
- If less than 16 bytes are left from this place on, the value has no type, and the later types are not tried.

| Input | Type |
|---|---|
| start of PNG and 8 bytes; start of PNG and 7 bytes | PNG; none |
| start of PNG at offset 56; at offset 57 | PNG; none |
| `%PDF-xx`, then `FF D8 FF` and more | JPEG |
| start of JPEG at offset 20 of 26 bytes | none |

`FileTail` gets the type and looks for its end anywhere in the last 20 bytes of the value:

| Type | Input | Result |
|---|---|---|
| PNG | the end; the end and 12 bytes | skipped |
| PNG | the end and 13 bytes; no end | `Malformed` |
| JPEG | `xx` and `FF D9` | skipped |
| PDF | `%%EOF` | skipped |

## Sensor data

For a value that starts with `{"sensor_data":"`. The decoder looks for `"}` in the last 5 bytes of the value. It compares bytes, and a NUL has no meaning. Entry `sensor-data-nul`.

| Input | Result |
|---|---|
| `{"sensor_data":"abc"}`; the same and CR LF; and 3 spaces; and NUL | skipped |
| the same and 4 spaces; without `}` | `Malformed` |
| `{"sensor_data":"abc`, NUL and `"}` | skipped [`sensor-data-nul`] |
