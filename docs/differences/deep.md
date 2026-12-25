# Differences in nested decoding

## name-restored

Reason: The names and the location of a value follow from the open decoders. So an error or an empty text in one value does not change the names of the values after it or around it.

Example: the field `q` with binary data in Base64 gives the name `q.#base64`. C++ has the name `#base64`.

## long-name

Reason: Names are never cut, whatever their length is.

Example: `a=1&` and a name of 70,000 bytes with the value `1` give a leaf with the whole name. C++ has a shorter name.

## long-value-parts

Reason: A value from 65,537 bytes on is examined in parts of 65,536 bytes. The borders do not depend on how the data arrives, in the body and inside other values.

Example: a value of 70,000 bytes gives a part with 65,536 and one with 4,464 bytes. C++ has parts of 16,384 to 65,536 bytes for the same bytes, or one part with all of them.

## empty-part

Reason: An empty piece of input is not the end of a value. Only the end of the input is.

Example: the pieces `a=1`, an empty one and `&b=2` give `a` = `1` and `b` = `2`.

## value-not-lost

Reason: A value whose decoder ends with an error is examined as well, in addition to the fields of the decoder. This is also so for a second decoder and for a value of more than one part.

Example: a body `a=1&b=…` of 100,000 bytes with the content type multipart gives `a`, `b` and the whole body. C++ has only the body.

## depth-lost

Reason: The depth of a value is the number of values around it. It follows from the nesting alone.

Example: a value after one with many layers has the same depth as it has without this one.

Consent: open

## nosql-prefix

Reason: For a name with an operator, the decoder gets the value as it is. In addition there is one leaf `<name>=<value>`. C++ puts the name before the text at every level.

Example: `filter[$ne]` with the value `a=1&b=2` gives `filter[$ne]` = `filter[$ne]=a=1&b=2`, `filter[$ne].a` = `1` and `filter[$ne].b` = `2`.

Consent: open
