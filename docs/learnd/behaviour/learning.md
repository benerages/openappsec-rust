# Learning

What a report of a window does: levels of trust for values, trusted sources, the detection of scanners, centralised data, and the job around them. In Rust these are the modules `go`, `never`, `window`, `confidence`, `trust`, `scanners` and `central` of `oas-learn-core` and `sync` of `oas-learnd`. The Go source is `internal/app/learning` of SmartSync, tag `v1.1.38-5`.

[files](files.md) has the form of the files, [steps](steps.md) the sequences for comparison. Words in brackets such as `trim-order` are entries in `docs/learnd/differences.md`.

| Word | Meaning |
|---|---|
| key | where something was sent, for example `url_param#q` or `url#/a` |
| value | what was sent there: an indicator or a type |
| source | who sent it |
| level | how far a value of a key is learned, from 0. From 100 on it belongs to the set of learned values |
| total | the sources of the null value: everybody who used the key |
| log | key → value → set of sources, of one window |

Every map and set below is without order. A set has each source once. All texts are compared byte by byte unless a rule says otherwise. Example sources are `1`, `2`, `3`.

## Functions that count like Go

### Logarithm

The natural logarithm must have the bits of Go on amd64. The logarithm of a C library or of Rust differs in the last bit for some numbers, for example for 3. All steps are 64-bit operations in exactly this order, without fused multiply-add. Only x ≥ 1 is needed.

```text
split x = f1 * 2^k with 0.5 <= f1 < 1
if f1 < 0x3fe6a09e667f3bcd (sqrt(2)/2):  f1 = f1 * 2, k = k - 1
f    = f1 - 1
s    = f / (2 + f)
s2   = s * s
s4   = s2 * s2
t1   = s2 * (L1 + s4 * (L3 + s4 * (L5 + s4 * L7)))
t2   = s4 * (L2 + s4 * (L4 + s4 * L6))
r    = t1 + t2
hfsq = (0.5 * f) * f
ln   = k * HI - ((hfsq - (s * (hfsq + r) + k * LO)) - f)
```

| Name | Bits | Name | Bits |
|---|---|---|---|
| HI | `3fe62e42fee00000` | L4 | `3fcc71c51d8e78af` |
| LO | `3dea39ef35793c76` | L5 | `3fc7466496cb03de` |
| L1 | `3fe5555555555593` | L6 | `3fc39a09d078c69f` |
| L2 | `3fd999999997fa04` | L7 | `3fc2f112df3e5244` |
| L3 | `3fd2492494229359` | | |

`ln(1)` is 0. The checksum over all integers from `a` to `b` is FNV-1a with 64 bits (start `cbf29ce484222325`, factor `100000001b3`) over the 8 bytes of `ln(n)`, little endian, for n = a, a+1, ..., b:

```text
1 to 3        820168ba989a177d
1 to 100000   6f81069e0176f219
```

200 values, each with n and the bits of `ln(n)`. This table and the checksums were computed from the steps above with a separate program. The Go code gives the same bits, recorded with the steps `ln` and `ln_sum`.

```text
     1 0000000000000000       2 3fe62e42fefa39ef       3 3ff193ea7aad030a       4 3ff62e42fefa39ef       5 3ff9c041f7ed8d33
     6 3ffcab0bfa2a2002       7 3fff2272ae325a57       8 4000a2b23f3bab73       9 400193ea7aad030b      10 40026bb1bbb55516
    11 40032ee3b77f374c      12 4003e116bcd39e7d      13 400485042b318c51      14 40051cca16d7bba8      15 4005aa16394d481f
    16 40062e42fefa39ef      17 4006aa6bc1fa7f7a      18 40071f7b3a6b9186      19 40078e360604b32c      20 4007f7427b73e391
    21 40085b2e946faeb1      22 4008ba74773dc5c8      23 4009157dfdd1b3f0      24 40096ca77c922cf9      25 4009c041f7ed8d33
    26 400a1094eaf01acd      27 400a5ddfb8038490      28 400aa85ad6964a23      29 400af038cbcdfe1f      30 400b35a6f90bd69b
    31 400b78ce48912b5a      32 400bb9d3beb8c86b      33 400bf8d8f4d5b8d1      34 400c35fc81b90df6      35 400c715a530ff3c5
    36 400cab0bfa2a2002      37 400ce328ee3ac7bd      38 400d19c6c5c341a8      39 400d4ef968880dd6      40 400d82d33b32720d
    41 400db565458eac4e      42 400de6bf542e3d2d      43 400e16f01614ec11      44 400e460536fc5443      45 400e740b76a3c9a4
    46 400ea10ebd90426c      47 400ecd1a2f90f0b6      48 400ef8383c50bb74      49 400f2272ae325a57      50 400f4bd2b7ac1baf
    51 400f7460ff5100ff      52 400f9c25aaaea949      53 400fc32868223cab      54 400fe97077c2130c      55 4010078259bafef3
    56 401019f5cb2a6c50      57 40102c15a1ad9a59      58 40103de4c5c6464d      59 40104f65f9c72979      60 4010609bdc65328b
    61 40107188eb126c0d      62 4010822f8427dceb      63 40109291e8e3181b      64 4010a2b23f3bab73      65 4010b29293942975
    66 4010c234da4a23a6      67 4010d19af128112d      68 4010e0c6a0bbce39      69 4010efb99d941abb      70 4010fe7589674121
    71 40110cfbf424d6c9      72 40111b4e5cf4573f      73 4011296e33222fe6      74 4011375cd6fcab1c      75 4011451b9aa2075c
    76 401152abc2c0e812      77 4011600e874c323c      78 40116d4514234e29      79 40117a5089afb173      80 40118731fd788044
    81 401193ea7aad030b      82 4011a07b02a69d65      83 4011ace48d62e482      84 4011b92809f665d4      85 4011c5465ef8a30a
    86 4011d1406ae9bd46      87 4011dd1704923fd2      88 4011e8cafb5d7160      89 4011f45d17ae8af6      90 4011ffce1b312c10
    91 40120b1ec1255cbe      92 4012164fbea76874      93 40122161c2f3d670      94 40122c5577a7bf99      95 4012372b80fdbce3
    96 401241e47e07a4f8      97 40124c8108e54bf8      98 40125701b6f8746a      99 4012616719161d2b     100 40126bb1bbb55516
  1000 401ba18a998fffa0    2000 401e6752f96f46de    3000 402003429c1da031    4000 4020968daca7470e    5000 402108cd8bc5b177
  6000 40216626cc0d43d0    7000 4021b513a28e4b1b    8000 4021f971dc96eaad    9000 402235bfeb734093   10000 40226bb1bbb55516
 11000 40229c7e3aa7cda3   12000 4022c90afbfce76f   13000 4022f206579462e4   14000 402317f7d27deeba   15000 40233b4adb1b51d8
 16000 40235c560c868e4c   17000 40237b603d469faf   18000 402398a41b62e432   19000 4023b452ce492c9b   20000 4023ce95eba4f8b4
 21000 4023e790f1e3eb7c   22000 4023ff626a977142   23000 40241624cc3c6ccc   24000 40242bef2bec8b0e   25000 402440d5cac3631d
 26000 402454ea87840683   27000 4024683d3ac8e0f4   28000 40247adc026d9259   29000 40248cd37fbb7f58   30000 40249e2f0b0af577
 31000 4024aef8deec4aa7   32000 4024bf3a3c7631eb   33000 4024cefb89fd6e04   34000 4024de446d36434e   35000 4024ed1be18bfcc1
 36000 4024fb884b5287d1   37000 4025098f8856b1bf   38000 40251736fe38d03a   39000 40252483a6ea0346   40000 4025317a1b949c53
 41000 40253e1e9e2baae4   42000 40254a7521d38f1b   43000 40255681524d3ad4   44000 402562469a8714e1   45000 40256dc82a70f239
 46000 40257908fc2c106b   47000 4025840bd8ac3bfe   48000 40258ed35bdc2ead   49000 40259961f8549666   50000 4025a3b9fab306bc
 51000 4025addd8c9c4010   52000 4025b7ceb773aa22   53000 4025c18f66d08efb   54000 4025cb216ab88493   55000 4025d48679a57f49
 56000 4025ddc0325d35f8   57000 4025e6d01d9eccfd   58000 4025efb7afab22f7   59000 4025f87849ab948c   60000 402601133afa9916
 61000 40260989c25135d7   62000 402611dd0edbee46   63000 40261a0e41398bde   64000 4026221e6c65d58a   65000 40262a0e9692148b
 66000 402631dfb9ed11a3   67000 40263992c55c0867   68000 402641289d25e6ec   69000 402648a21b920d2d   70000 40265000117ba060
 71000 4026574346da6b35   72000 40265e6c7b422b70   73000 4026657c665917c3   74000 40266c73b846555e   75000 402673531a19037e
 76000 40267a1b2e2873d9   77000 402680cc906e18ee   78000 40268767d6d9a6e5   79000 40268ded919fd88a   80000 4026945e4b843ff2
 81000 40269aba8a1e8155   82000 4026a102ce1b4e82   83000 4026a73793797211   84000 4026ad5951c332ba   85000 4026b3687c445155
 86000 4026b965823cde73   87000 4026bf50cf111fb9   88000 4026c52aca76b880   89000 4026caf3d89f454b   90000 4026d0ac5a6095d8
 91000 4026d654ad5aae2f   92000 4026dbed2c1bb40a   93000 4026e1762e41eb08   94000 4026e6f0089bdf9d   95000 4026ec5b0d46de42
 96000 4026f1b78bcbd24c   97000 4026f705d13aa5cc   98000 4026fc4628443a05   99000 40270178d9530e66  100000 4027069e2aa2aa5b
```

### White space

`trim_space` removes characters with the Unicode property White_Space at both ends: U+0009 to U+000D, U+0020, U+0085, U+00A0, U+1680, U+2000 to U+200A, U+2028, U+2029, U+202F, U+205F, U+3000. U+200B and U+FEFF stay.

### Case

`equal_fold` compares two texts character by character with the simple case folding of Unicode. Next to ASCII letters, `ſ` (U+017F) equals `s` and `S`, and the Kelvin sign U+212A equals `k` and `K`. `ß` does not equal `ss`: a character always stands for one character.

```text
"parametername" "parameterName" => equal
"ſource" "source"               => equal
"source " "source"              => different
```

### Whole numbers

`parse_int`: an optional `+` or `-`, then one or more digits 0 to 9, in the range of 64 bits. Nothing else.

```text
"5" => 5    "+5" => 5    "-1" => -1    "007" => 7    "-0" => 0
"9223372036854775807" => 9223372036854775807
"" "+" "1_0" " 1" "0x1" "9223372036854775808" => no number
```

### Paths

`clean_path`: several `/` become one; a part `.` goes away; a part `..` goes away together with the part before it; `..` directly after a leading `/` goes away; without a leading `/`, a `..` with nothing before it stays; a `/` at the end goes away except in `/`; an empty result is `.`.

```text
"/a/../.env" => "/.env"    "//x/" => "/x"    "/../.env" => "/.env"    "/./x" => "/x"
"" => "."    "a/.." => "."    "../a" => "../a"    "/" => "/"    "/a/b/.." => "/a"    "/..." => "/..."
```

## Windows

A day has twelve windows of two hours, for all types. The name is `window_<day>_<n>`, with days since 1970 and n from 0 to 11.

- **Number:** split the name at `_`. With exactly three parts, and if the second and third part are whole numbers, the number is `second * 12 + third`. The first part is not looked at, and n is not limited to 0 to 11.
- Any other name is **unknown**. This includes a number that does not fit into 64 bits, also as a result of the calculation. Go keeps the lowest 64 bits of the result instead, so `window_9223372036854775807_1` is the window -11 there (`window-overflow`).
- **Name of a number:** `window_<number / 12>_<number % 12>`, both rounded towards zero, so a negative number has a negative rest.
- **Too old:** a window is too old for a later one if `later - (window + 1) > 12`. A difference of 13 is not too old, 14 is. The Rust code calculates this with more than 64 bits, because `last_window` can be any 64-bit number.

```text
window_1_2 => 14        abc_1_2 => 14       window_+1_2 => 14     window_1_15 => 27
window_0_-7 => -7       window_-1_0 => -12  window_-1_-1 => -13
remote, window_1, window_x_1, window_1_2_3, window_9223372036854775807_1 => unknown
14 => window_1_2        27 => window_2_3    -7 => window_0_-7
next of window_1_11 => window_2_0
```

## Levels

This part is for the types `Indicators/Confidence` and `Type/Confidence`.

| | `Indicators/Confidence` | `Type/Confidence` |
|---|---|---|
| least sources | 3 | 10 |
| least windows | 5 | 5 |
| ratio | 0.8 | 0.8 |
| null value | `""` | `unknown` |
| scanners are left out | yes | no |

Input: the window, the log of all its files, data that waited, the state, the decisions, the scanners, and the setting `LEARN_ALL_PATHS`. Output: the new state, and data that waits for a later window.

### Order

1. Join the files of the window: a log with all sources of all files. A value whose list of sources is empty exists without sources. A key without values exists too.
2. Read the state, see "Reading the state".
3. Join the data that waited, see "Data that waits".
4. Remove the keys that are never learned from the log, the levels and the set, see "Paths that are never learned".
5. Go through each key of the log, see "A key of the window".
6. Lower the levels of values that were not seen, see "Values that were not seen".
7. Make the new state, see "The new state".
8. Decide which data waits.

### Decisions

A decision counts only if `decision` is exactly `benign`.

- **A key is benign** if there is such a decision whose `eventType` equals `parameterName` (`equal_fold`) and whose `eventTitle` is exactly the part of the key after the first `#`. Without `#`, it is the whole key. For `url#/.env` the title is `/.env`, for `body#a#b` it is `a#b`.
- **A source is benign** if there is such a decision whose `eventType` equals `source` (`equal_fold`) and whose `eventTitle` is exactly the source.

**The count of a set of sources** is the sum over its sources: a benign source counts as the least sources (3 or 10), every other one as 1.

### A key of the window

"Leave out scanners" removes from a set of sources all sources that are scanners, except benign ones. It is done only for `Indicators/Confidence` and only if the key is not benign.

1. **Exactly one value**, whichever it is: leave out scanners. The key has too few sources if the count of this value is below the least sources. Nothing else happens: no level rises, and the data does not wait.
2. Else take the total: the sources of the null value, or none if the key has no null value. Leave out scanners. Remember whether one was left out.
3. **The count of the total is below the least sources:** the key has too few sources. No level changes.
   - No scanner was left out of the total: the data of the key waits as it is, also with scanners in the other values.
   - One was left out and the total is now empty: the data does not wait.
   - One was left out and others remain: leave out scanners in every other value as well. The rest waits.
4. **Else** go through each value except the null value:
   - Leave out scanners.
   - `level = max(0, old level)`; a value without a level has 0.
   - `level = max(0, level + step)`, with twice the step if the key is benign.
   - From 100 on, the value joins the set of the key. There is no upper limit.

A value gets an entry with its level also if the level is 0.

For data that waits, a value without sources is left out. A key without any value left waits with `"value": null`; the Rust code may write `[]` (`empty-list`).

### Step

`count` is the count of the sources of the value, `total` that of the total, `min` the least sources:

```text
no sources: step = -20
ratio  = count / total
benign key: if ratio < 0.25: ratio = 0.25;  if count = 1: count = 2
step   = (20 * (ratio / 0.8)) * (ln(count) / ln(min))
```

20 is `ceil(100 / least windows)`. "No sources" also covers a value that came with an empty list, and one whose sources were all left out as scanners. `count` can be larger than `total` if a source is missing in the total.

| min | count of total | benign key | step | bits |
|---|---|---|---|---|
| 3 | 3 of 3 | no | 25 | `4039000000000000` |
| 3 | 3 of 6 | no | 12.5 | `4029000000000000` |
| 3 | 1 of 3 | no | 0 | `0000000000000000` |
| 3 | 2 of 3 | no | 10.515495892857624 | `402507ef13e21775` |
| 3 | 3 of 4 | no | 18.75 | `4032c00000000000` |
| 3 | 4 of 4 | no | 31.546487678572877 | `403f8be69dd32331` |
| 3 | 5 of 20 | no | 9.156084504487046 | `40224fea4ee45e53` |
| 3 | 9 of 9 | no | 50.000000000000014 | `4049000000000002` |
| 3 | 100 of 100 | no | 104.79516371446924 | `405a32e3f659271f` |
| 3 | 0 of 3 | no | -20 | `c034000000000000` |
| 3 | 1 of 3 | yes | 5.257747946428812, doubled 10.515495892857624 | `401507ef13e21775`, `402507ef13e21775` |
| 3 | 1 of 5 | yes | 3.9433109598216096, doubled 7.886621919643219 | `400f8be69dd32331`, `401f8be69dd32331` |
| 3 | 3 of 3 | yes | 25, doubled 50 | |
| 3 | 0 of 3 | yes | -20, doubled -40 | |
| 10 | 10 of 10 | no | 25 | |
| 10 | 9 of 10 | no | 21.47045646238481 | `4035786fd5b02276` |
| 10 | 5 of 10 | no | 8.737125054200234 | `402179687481b458` |
| 10 | 11 of 11 | no | 26.034817128955623 | `403a08e9c67e347c` |

One benign source alone is 3 of 3 and gives 25.

### Values that were not seen

For each key with levels: if the key is in the log, is not benign and does not have too few sources, then every value with a level that is not in the log for this key gets `level * 0.8`. This includes levels on the null value if the log has none.

- A key that is not in the log keeps its levels.
- "In the log" means the name of the value is there, also without sources. Such a value got the step instead.
- A key with exactly one value and enough sources lowers all other values.
- The set does not change here. A value stays in the set when its level falls below 100.

```text
75 => 60    100 => 80    12.5 => 10
```

### Reading the state

- **Set:** entries with the same key are joined.
- **Levels:** entries with the same key are joined. If a value occurs twice, the last level counts.
- **White space:** if the state has a value with white space at its ends and also the trimmed value for the same key, the trimmed value gets the higher one of both levels. The value with white space keeps its own. If the trimmed value is not there, it is not created. Go does this only if the trimmed value comes first in the file; Rust always does it (`trim-order`).
- **`last_window`** is kept, `version` and `second` are not needed any more.

### The new state

- `version` is 1. A key without values is left out, in the levels and in the set.
- **Endings:** for each key with levels that ends in `.html`, else in `.#base64`, take the key without this one ending. All its levels are taken over: a value that is missing here is added, for others the higher level counts. The other key stays as it is. The set is not touched. A key of which no level is known does not get any. Keys are handled in the order of their bytes, so that `url#/a` comes before `url#/a.html` and this one before `url#/a.html.#base64`. Go has a random order; this is one of them (`ending-order`).
- **White space**, after the endings: a value with white space at its ends gets the level of the trimmed value of the same key if that is higher.
- **Set:** `second` is 0. The empty value `""` is not written. A key whose set has only the empty value is written with `"first": []`.
- `last_window`: the higher one of the number of this window and the old `last_window`. For a window with an unknown name, the old one. The number 0 is not written and means "none" when it is read again.

```text
levels url#/a: x 40, y 10;  url#/a.html: x 20, z 5   => url#/a.html: x 40, y 10, z 5
levels k: " a" 50, "a" 30, k is not in the window    => k: " a" 50, "a" 50
levels k: " a" 30, "a" 50, k is not in the window    => k: " a" 50, "a" 50
levels k: " a" 50, "a " 30                           => unchanged
```

### Data that waits

Data of keys with too few sources is stored for a later window as `T/A/Y/<window>/msrv/carry-on.data`.

**Where to look.** `last` is `last_window` of the state, `now` the number of the window.

| Case | Data is taken from |
|---|---|
| the name of the window is unknown | nowhere |
| `last` is 0, which is also the value of a missing one | the folder of `now` |
| `last` is too old for `now`, or `now` is too old for `last` | nowhere |
| else | the folder of `last + 1` |

**Joining.** `from` is `last`, or `now - 1` if `last` is 0. For each source of each value of each key in the data:

1. The window of the source is its entry in `older`, or `from`.
2. If this window is too old for the higher one of `now` and `from`, the source is dropped.
3. If the log already has the source for this key and value, its window becomes the higher one of its window and `now`.
4. The source joins the log. Its window is remembered.

A key or value of the data without sources does not appear in the log through this. If the data names a source twice for the same value, the second time counts as rule 3.

**Storing.** `last'` is the new `last_window`.

| Case | What happens |
|---|---|
| the name of the window is unknown | nothing is stored |
| `now` is too old for `last'` | nothing is stored; the data of this window does not wait |
| no key waits, and `now` is higher than the old `last` | nothing is stored |
| else, also if no key waits | the data is stored in the folder of `last' + 1` and replaces what is there |

The last row covers a late window, and the same window again: it has used the waiting data, so the file is replaced even by `{"window_logger":[]}`.

If the number after `last'` does not fit into 64 bits, nothing is stored.

`older` has an entry for each source whose window is below `last'`. The window of a source is the one remembered while joining, or `now` for all others.

**Examples** with the key `url_param#q`, each source in the null value and in `x`; windows of day 1, the number is 12 + n:

```text
1_1 {1,2}        => last 13, waits in window_1_2: 1, 2
1_4 {3}          => taken from window_1_2. 3 of 3: level 25, last 16. Nothing is stored

1_3 {1}          => last 15, waits in window_1_4: 1
1_1 {2}  (late)  => taken from window_1_4. 1 and 2 wait again in window_1_4; last stays 15;
                    "older": {"url_param#q": {"": {"2": 13}, "x": {"2": 13}}}
1_4 {3}          => 3 of 3: level 25

1_3 {1,2}        => last 15, waits in window_1_4
1_1 {3}  (late)  => 3 of 3: level 25. window_1_4 gets {"window_logger":[]}
1_4 {4}          => 1 source: waits in window_1_5, level 25

1_1 {1,2}        => last 13, waits in window_1_2
other {4}        => unknown name: 1 source, nothing waits, last stays 13
1_3 {3}          => taken from window_1_2: level 25

101_8 {1,2}      => last 1220, waits in window_101_9
100_0 {3}        => number 1200, too old: nothing is taken or stored
101_9 {4}        => taken from window_101_9: 1, 2, 4: level 25
```

A single window per source, three sources needed:

| Windows, each with one new source | Level at the end |
|---|---|
| 100_1, 100_2, 100_3 | 25 |
| 100_1, 100_2, 100_4 | 25 |
| 100_1, 100_3, 100_5 | 25 |
| 100_9, 100_11, 101_1 | 25 |
| 100_2, 100_3, 101_3 (difference 13) | 25 |
| 100_1, 100_3, 101_3 (difference 14 for the first) | 0 |
| 100_1, 100_2, 101_4 | 0 |
| 100_1, 100_2, 100_4, 100_6, 100_8, 100_10 | 50 |

### More examples

`q` stands for `url_param#q`. "Before" is the state, sources are written `value: sources`, and all are for indicators.

| Before | Window | After |
|---|---|---|
| x 75 | `"": 1 2 3`, `x: 1 2 3` | x 100, x is in the set |
| x 100, in the set | `"": 1 2 3`, `y: 1` | x 80, y 0, x stays in the set |
| x 75 | `"": 1 2 3` only | x 60 |
| x 75 | `"": 1 2` only | x 75, nothing waits |
| x 75 | `"": 1 2 3` only, 1 is a scanner | x 75: two sources are too few |
| x 75 | `x: 1 2 3` only | x 75: no step without a total; other values would be lowered |
| – | `"": 1 2`, `x: 1`, `y:` none | waits: `"": 1 2`, `x: 1` |
| – | `x: 1`, `y: 2`, no null value | total is empty: both wait |
| – | key without values | waits as key without values |
| – | `"": 1 2 3`, `x: 1`, 1 is a scanner | waits: `"": 2 3` (x has no sources left) |
| – | `"": 2 3`, `x: 1`, 1 is a scanner | waits: `"": 2 3`, `x: 1`, because the total had no scanner |
| – | `"": 1`, `x: 1`, 1 is a scanner | nothing waits, no level |
| x 30 | `"": 1 2 3 4`, `x: 1`, 1 is a scanner | x 10: total 3, x without sources, step -20 |
| x -1680 | `"": 2 3 4`, `x: 2 3 4` | x 25: a negative level counts as 0 |
| x 75, q is benign | `"": 1 2 3`, `y: 1` | x 75, y 10.515495892857624 |

## Paths that are never learned

`never_learned(key)`:

1. Split the key at the first `#`. The first part must be exactly `url` or `body`, and the second one must begin with `/`. Else the answer is no. A key without `#` gives no.
2. Remove `.#base64` at the end, at most once.
3. Decode twice: each time, every `%` followed by two hexadecimal digits becomes the byte. Everything else stays, also a `%` that is not followed by two such digits. Decoded bytes are not looked at again in the same pass.
4. Replace each `\` by `/`.
5. Remove each `;` with everything after it up to the next `/`.
6. `clean_path`.
7. Lower case: ASCII letters; in addition U+0130 becomes `i` and U+212A becomes `k`. No other character becomes an ASCII letter.
8. The answer is yes if the result is one of the files, is one of the folders, or begins with one of the folders and `/`.

33 files:

```text
/.env  /.env.backup  /.env.bak  /.env.dev  /.env.local  /.env.old  /.env.prod  /.env.production  /.env.save  /.env.staging
/.git-credentials  /.git/config  /.git/index
/.aws/config  /.aws/credentials  /.docker/config.json  /.kube/config
/.htpasswd  /.my.cnf  /.netrc  /.npmrc  /.pgpass  /.pypirc  /.vscode/sftp.json
/.bash_history  /.mysql_history  /.zsh_history
/wp-config.php.bak  /wp-config.php.old  /wp-config.php.save  /wp-config.php.swp  /wp-config.php.txt  /wp-config.php~
```

4 folders, with everything below them:

```text
/.git/logs  /.ssh  /.svn  /vendor/phpunit/phpunit/src/util/php/eval-stdin.php
```

| Yes | No |
|---|---|
| `url#/.env`, `body#/.env` | `url_param#/.env`, `header#/.env`, `URL#/.env`, `url#.env` |
| `url#//.env`, `url#/%2eenv`, `url#/.%65nv`, `url#/%252eenv` | `url#/%zz` |
| `url#/.ENV`, `url#/.G\u0130T/config`, `url#/.\u212Aube/config` | `url#/.environment`, `url#/.env.example` |
| `url#/a/../.git/config`, `url#/.git\config`, `url#/..;/.env`, `url#/.env;a=1` | `url#/.git/HEAD`, `url#/.git/info/refs`, `url#/user/project.git/config` |
| `url#/%2essh/100%`, `url#/.ssh/id_rsa`, `url#/.svn`, `url#/.git/logs/HEAD` | `url#/.sshkeys`, `url#/.ssh/../login`, `url#/login;/.env/x` |
| `body#/.env.#base64` | `body#/.env.#base64.#base64`, `url#/.env.html` |
| `url#/.env/` | `url#/x/.env`, `url#/`, `url#/wp-config.php`, `url#/wp-login.php` |

In the learning, a key is removed if `never_learned` says yes and the key is not benign. It is removed from the log (also what waited), from the levels and from the set, in every window of the asset, also if the window does not have the key. This is for both types `Confidence`, not for trusted sources. `LEARN_ALL_PATHS` equal to `true` (`equal_fold`) turns it off; any other value and an empty one leave it on.

A copy of the state of the agent keeps such keys; the next window removes them.

## Trusted sources

This part is for `Indicators/Trust` and `Type/Trust`. The new state is the union of the state and all files of the window: every key, value and source. Nothing is ever removed, there are no numbers, no decisions, no scanners and no trimming. A key without values and a value without sources stay.

- If the list of files is empty, the state is written again with the same content.
- If the list has files but all are gone, the job fails and nothing is written.

```text
state  k: v: 1 2          window k: v: 2 3, w: 4      => k: v: 1 2 3, w: 4
```

## Scanners

Used for `Indicators/Confidence` only. A report for the type `ScannersDetector` itself does nothing.

**State:** the last windows, the oldest one first. Each maps source → key → set of indicators. After joining the files of a window, this window is added at the end, also if there was no file and it is empty. If there are then more than five, the first ones are dropped until five are left. So five windows that were processed count, however far apart they are.

**Who is a scanner:**

1. Join all windows of the state: for each source and key the union of the indicators.
2. A source with fewer than three keys is none.
3. A source is a scanner if at least three of its keys have exactly the same set of indicators. Empty sets are equal to each other.

Rust compares the sets. Joining does not change the windows in the state.

| Keys of a source, after joining | Scanner |
|---|---|
| a: x, b: x, c: x | yes |
| a: x, b: x, c: x, d: y | yes |
| a: x, b: x, c: y, d: y, e: z | no |
| a: x, b: x | no |
| a: x y, b: y x, c: x y | yes |
| a: x, b: x, c: x y | no |
| a: x, b: x, c: x; a later window adds a: y | no, as long as the later window is among the five |

A source that is a scanner is left out of the counting only; see "A key of the window".

## Centralised data

One file has the data for all four learners. The files of a window are joined first: the union of the trusted sources; per key the union of the total sources, and per indicator and type the union of the sources. A file without data (`{}`, `null`) changes nothing, but it counts as a file.

From the result `unifiedIndicators` come four logs. For each key of `logger`:

| Learner | Values of the key |
|---|---|
| `Indicators/Confidence` | each entry of `indicators` with its sources. If `totalSources` is not empty, it becomes the null value `""` and replaces an indicator of that name |
| `Type/Confidence` | each entry of `types` except `long_random_text`. If `totalSources` is not empty, it becomes the null value `unknown` and replaces a type of that name |
| `Indicators/Trust` | only if at least one trusted source is in `totalSources`: per indicator the sources that are trusted. An indicator without any does not appear |
| `Type/Trust` | the same with `types`, here including `long_random_text` |

An indicator or type with an empty list is a value without sources for the two types `Confidence`. A key without any values appears there as a key without values. Without trusted sources, both logs of trust are empty.

```text
trustedSources 1; logger: k: totalSources 1 2 3; indicators x: 1 2; types t: 2, long_random_text: 1
  Indicators/Confidence   k: "": 1 2 3, x: 1 2
  Type/Confidence         k: unknown: 1 2 3, t: 2
  Indicators/Trust        k: x: 1
  Type/Trust              k: long_random_text: 1
```

Each learner then works as for its own files. Without data in the files, all four logs are empty: data that waited is joined and stored again for the folder after this window if it still waits, `last_window` moves on, and all states are written.

## The job

### The report

`POST /api/sync` with the header `X-Tenant-Id` and this body:

```json
{"assetId": "A", "type": "Indicators/Confidence", "windowId": "window_1_2"}
```

| Case | Answer |
|---|---|
| no tenant, or an empty one | 400, body `missing tenant id` |
| the body is not one JSON object with texts in these fields | 500 |
| a field is missing, empty or null; the body is `null` | 400 |
| anything else, also an unknown type or name of a window | 200 with an empty body, at once. The work follows in the background |

`Content-Type` is always `application/json; charset=UTF-8`. Names of fields ignore case, unknown fields are allowed. The body of 500 and 400 for a missing field is

```json
{"Timestamp":"2026-01-02T03:04:05.006Z","Path":"/api/sync","Code":"400","Message":"Bad Request"}
```

with the time in UTC and milliseconds, `Code` as text, and `Internal Server Error` for 500.

Rust queues the work: 2 jobs at a time and at most 256 waiting (`queue-full`). If the queue is full, the answer is 503 in the same form with `Service Unavailable`; no file changes and no lock is taken, so the same report can be sent again.

In Rust, jobs for the same tenant, asset and type run one after the other (`window-order`). `CentralizedData` writes the states of all types and does not run together with any other job of the same asset.

### Types

`type` is compared exactly.

| Type | Work |
|---|---|
| `Indicators/Confidence` | scanners, then levels |
| `Type/Confidence` | levels |
| `Indicators/Trust`, `Type/Trust` | trusted sources |
| `CentralizedData` | see below |
| `ScannersDetector` | none |
| anything else | none, one line in the log |

### Lock

Before any work the job takes a lock for tenant, asset, type and window. If it is taken, the job ends without doing anything. So a window counts once if several instances report it.

- The lock ends 5 minutes after it was taken, also after success and for types without work.
- If the job fails, the lock is freed at once, and the window can be reported again.
- An error during the first sync, see below, does not free the lock.
- No lock survives the start or the end of the process.
- Rust counts exactly 5 minutes for each lock and keeps the four parts apart (`clean-lock`).

### Order for a type of its own

For the levels:

1. Take the lock.
2. Read the decisions `T/A/tuning/decisions.data`. If the file is missing, damaged or cannot be read, there are no decisions.
3. `Indicators/Confidence` only: the scanners.
   1. Read their state `T/A/ScannersDetector/remote/state.data`. A missing or damaged one is an empty one.
   2. List and read the files `T/A/ScannersDetector/W/`. A file that is gone since the list is skipped.
   3. Add the window, find the scanners, write the state.
4. Read the state `remote/confidence.data`. If it is missing, continue with "First sync".
5. If its `version` is 0 or missing, read `processed/confidence.data` and use it instead of the own state, as a whole and including `last_window`. If that is missing, damaged or cannot be read, keep the own state.
6. List the files of the window `T/A/Y/W/` and read them all. Files ending in `/msrv/carry-on.data` are skipped. A file that is gone since the list is skipped as long as another one is there.
7. Read the data that waits.
8. Compute.
9. Write the data that waits, if there is something to store.
10. Write the state.

Trusted sources have steps 1, 4, 6, 8 and 10. Their state has no version.

The state is written after each window, also if its content is the same: the agent looks at the time of the file.

### First sync

Only if there is no file for the state, and not for `CentralizedData`:

1. If `processed/confidence.data` exists, for trust `processed/data.data`, its content is copied to `remote/` as described in [files](files.md). The files of the window are not read and do not count.
2. If it does not exist, go on with step 6 above and an empty state.

For indicators, the scanners were handled before, so their state has this window already. The agent writes no `version` in `processed/`. Therefore the copy has version 0, and the next window begins with step 5 and the current file in `processed/`.

```text
processed: level 50;  no state;  window_1_1 with 3 of 3   => remote: level 50, no version, no last_window
window_1_2 with 3 of 3                                    => remote: level 75, version 1, last_window 14
```

### Errors

| What | Effect | Lock |
|---|---|---|
| state of the scanners cannot be read | no source is a scanner; their state and the files of their window are left alone; the levels are learned | kept |
| a file of the scanners is damaged or cannot be read, the list fails, or all listed files are gone | the scanners of the old state count; their state stays as it is; the levels are learned | kept |
| state of the scanners cannot be written | the scanners count including this window; the levels are learned | kept |
| state of the levels or of trust is damaged or cannot be read | the job fails | freed |
| list of the window fails | the job fails | freed |
| no file in the window, or all are gone (for trust: only if all are gone) | the job fails | freed |
| one file of the window is damaged or cannot be read | the job fails. Neither waiting data nor the state is written | freed |
| waiting data is missing or damaged | learned without it | kept |
| waiting data cannot be read | the job fails | freed |
| waiting data cannot be written | one line in the log, the state is still written | kept |
| state cannot be written | the job fails. Waiting data was written before | freed |
| a limit is reached, or the job takes longer than 120 seconds | the job fails | freed |
| anything during the first sync: `processed/` damaged or not readable, and all rows above that say "fails" | the state is not written, one line in the log, the job counts as done. Waiting data is written already if only the state cannot be written | kept |

If a job fails after step 3, the state of the scanners already has the window. The next report of this window adds it once more.

An error of the levels never changes their state. For `CentralizedData` see the next part.

### Order for centralised data

1. Take the lock.
2. List and read all files of `T/A/CentralizedData/W/`. A failed list, no file, all files gone, or a damaged or unreadable file: the job fails before anything is written.
3. Read the decisions.
4. The parts, one after the other: `Indicators/Confidence`, `Indicators/Trust`, `Type/Confidence`, `Type/Trust`. Go has a random order; this is one of them. For each part:
   1. For `Indicators/Confidence` first the scanners: read their state, add an empty window, find the scanners, write the state. The files of `ScannersDetector/W/` are not read. An error is handled as in the table above.
   2. Read the state of the part. A missing one is empty and learning begins at once: `processed/` is not copied. If the state exists with version 0, step 5 above holds.
   3. For the types `Confidence`: read the data that waits, from the folder of the part, `T/A/Indicators/Confidence/<window>/msrv/carry-on.data`.
   4. Compute, write the data that waits, write the state.

If a part fails, the job ends there and the lock is freed. The parts before it are written, and a new report counts them again.

### Gzip or plain

| File | Is gzip exactly if |
|---|---|
| state of the levels, and data that waits | one of the files of the window was gzip, or the waiting data that was read was gzip |
| state of trust | one of the files of the window was gzip |
| state of the scanners | one of the files of the scanners of this window was gzip |
| copy at the first sync | the file in `processed/` was gzip |
| all files written for `CentralizedData` | one of the files of the window was gzip; for a type `Confidence` also if the waiting data of this part was gzip |

Whether the old state was gzip does not matter, also not that of the agent in step 5. The waiting data can only be read after the files of the window, and both files that are written get the same encoding.

### Paths

The path is made of tenant, asset, type, window and the rest, joined with `/`.

- The agent sends its paths without encoding, and the storage decodes them once. The job makes the same name: it decodes the path once. The asset `a%2Fb` means `a/b`, `a%252Fb` means `a%2Fb`.
- `+`, `&`, `#`, `;` and all other characters stay part of the name, also in lists (`asset-path`).
- The names in a list are read as they are. Go decodes them once more, which matters for a name with `%` (`asset-path`).
- The storage cleans the name in the same way as for the requests of an agent.
- `?`, a `%` without two hexadecimal digits after it, and control characters make the job fail. Nothing is written.

### Storage over HTTP

If the storage runs in another process, `SHARED_STORAGE_HOST` gives the address `http://<host>/api`. Without it, `RP_BASEURL` is the whole address. Each request has the headers `X-Tenant-Id`, `X-Trace-Id` and `X-Correlation-Id`; the last two have the same new random UUID for all requests of a job. For asset data they have the first of `X-Trace-Id`, `X-Correlation-Id` and `X-Request-Id` of the request that is not empty, or are empty.

| Call | Request | Attempts |
|---|---|---|
| read | `GET <base>/T/A/...` | 200 is the file, 404 means missing. Status 500 and above, or a failed connection: again, 3 attempts in all. Any other status is an error at once. After a timeout no second attempt |
| write | `PUT <base>/T/A/...` | 200 is success. Any other status: again, 3 attempts in all. A failed connection is an error at once |
| list | `GET <base>/?list-type=2&prefix=T/A/Y/W/` | 1 attempt. The names are the texts of `Key` in `Contents` |

The time before attempt 2 is 1 second, before attempt 3 it is 2 seconds, each with up to 999 milliseconds of random time in addition. One request may take 2 minutes.

### Asset data

`GET /learning/asset_data` with `X-Tenant-Id` returns files as they are. The body of the request is JSON: `assetId` (needed), `type` and `windowId`.

- `type`, if not empty, must match `^[A-Za-z]+(/[A-Za-z]+)?$`, and `windowId` `^(window_[0-9]+(_[0-9]+)?|remote|processed)$`. Else, and without `assetId`, the answer is 400 in the form above. A body that is no JSON object with texts in these fields gives 500; `null` is like `{}`.
- The files are those below `T/A/`, `T/A/<type>/` or `T/A/<type>/<windowId>/`. Without a type, the window is ignored.
- No file, a failed list, or a file that is damaged, cannot be read or is no JSON object: 500 in the form above.
- Else 200 with `{"Files":[{"Filename":"T/A/...","Data":{...}}]}`, in the order of the list. `null` in a file gives `"Data":null`. Every number becomes a 64-bit floating point number and is written as a level is, see [files](files.md); of a repeated name the last value counts.

## Limits

[files](files.md) has the limits for reading. A job checks its time of 120 seconds after each file and after each 1000 keys. A table holds at most 10'000 locks; if it is full, the answer to the report is 503.

## The tests of Go

`internal/app/learning/operations_test.go` has 28 tests, with a storage in memory and the state `{"version":1,"confidence_set":[],"confidence_levels":[]}` unless told otherwise. They are part of the recorded sequences. `q` is `url_param#q`, "all" the null value; the level is that of `x`.

| Test | Input | Result |
|---|---|---|
| `TestMissingFileDoesNotLoseTheWindow` | one file with 3 of 3, a second one is gone | level above 0 |
| `TestBenignParameter` | 1 of 3, decision benign for `q` with type `parameterName`, `parametername`, `url`, `""` | above 0 for the first two, 0 for the others |
| `TestScannerIsNoSource` | 3 of 3, source 1 has a: x, b: x, c: x | 0, and the state of the scanners is stored |
| `TestBrokenScannerDataDoesNotStopLearning` | 3 of 3; the state or the file of the scanners is empty | above 0 |
| `TestStateStaysWhenAllFilesAreGone` | all listed files of both kinds are gone | an error, both states unchanged |
| `TestScannerWindowsStayApart` | window 1_0: source 1 with key a, 1_1: key b | the state has b once |
| `TestDecisionsGoBeforeScannerDetection` | see below | see below |
| `TestWindowsWithoutTraffic` | the table under "Data that waits" | the same |
| `TestCarriedDataCountsOnce` | the examples there; 1_1 {1,2}, 1_2 {3}, 1_4 {4}; 1_1 {1,2}, 1_3 {3}, 1_2 {4} | 25 each |
| | waiting data in a state without `last_window` | in the folder of the window itself it counts, 25; in the folder of the window before it does not, 0 |
| `TestWaitingDoesNotLowerTheLevel` | 25, then three windows with source 1 and value y only | 25 |
| `TestSyncWithoutDataChangesNothing` | 1_1 {1,2}; 1_2 without a file; 1_3 {3} | state unchanged after 1_2; 25 at the end |
| `TestScannersOnBenignParameterWait` | `q` is benign; 1, 2, 3 in one window each, each a scanner | above 0 |
| `TestTypesAlsoSkipEmptyWindows` | types, 5 sources in 1_10 and 5 others in 2_0 | 25 |
| `TestCarryOnGoesToTheNextWindowOfTheAgent` | one source in `window_1_11`, both types | waits in `window_2_0` |
| `TestNeverLearnedPaths` | keys as in the table above; also a state with learned keys of the list | removed or learned as the table says; benign and `LEARN_ALL_PATHS` keep them |
| `TestNeverLearnedPathsDoNotWait` | `body#/.env` with one source, also in waiting data | nothing is stored for the next window |
| `TestCarriedDataGetsTooOld` | windows 1200 to 1240 with other traffic; sources in 1200, 1220, 1240 | 0 |
| | 1200, 1212, 1214 | 0 |
| | 1200, 1206, 1213 | 25 |
| | source 1 in 1200 and again in 1210, 2 in 1211, 3 in 1222 | 25 |
| `TestDamagedScannerStateIsReplaced` | damaged state of the scanners, source 1 is a scanner now | 0, new state with source 1 only |
| `TestUnreadableScannerStateIsKept` | it cannot be read | file unchanged |
| `TestKnownScannersStayOut` | 1 was a scanner in 1_1; file of 1_2 damaged or unreadable; 3 of 3 in 1_2 | 0 |
| `TestUnreadableCarriedDataIsNotLost` | the waiting data cannot be read in 1_2, later it can | an error, then 25 |
| `TestDamagedCarriedDataDoesNotStopLearning` | 1_1 {1}, waiting data damaged, 1_2 {2,3}, 1_3 {4} | 25 |
| `TestLevelIsNeverNegative` | 1 of 4, 1 is a scanner, three times; also from -1680 | 0; then 3 of 3 gives 25 |
| `TestOnlyEnoughSourcesLowerTheLevel` | 75; all: 1, 2, 3 sources, or 3 with a scanner | 75, 75, 60, 75 |
| `TestCentralDataWithoutContent` | one file `{}` or `{"unifiedIndicators":null}`, one with 3 of 3 | 25 |
| `TestCentralDataIsCarriedOn` | one source in each of three windows | 25 |
| `TestCentralDataWithoutScannerState` | state of the scanners damaged or unreadable, 3 of 3 | 25 |
| `TestVeryLateWindowStaysAlone` | the last example under "Data that waits" | 0, then 25 |

`TestDecisionsGoBeforeScannerDetection`, all sources in the null value and in `x`:

| Sources | Scanners | Benign | Level |
|---|---|---|---|
| 1 2 3 | 1 2 3 | – | 0 |
| 1 2 3 | 1 2 3 | the parameter `q` | above 0 (50) |
| 1 | 1 | the parameter `q` | 0: one source waits |
| 1 2 3 | 1 2 3 | the sources 1, 2, 3 | above 0 (9 of 9, 50.000000000000014) |
| 1 | 1 | the source 1 | above 0 (3 of 3, 25) |
| 1 2 | 1 2 | the source 1 | above 0 (3 of 3, 25) |
| 1 2 | 1 | the source 3 | 0 |
