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

Each part is tested for Base64 alone. In a JSON string of 65,536 commas and `YWJjZA==`, the second part gives `abcd`. C++ tests the whole string, which is no Base64.

A shorter value is one part. A percent-encoded form value of 20,000 bytes with a key and a JSON document in Base64 gives all fields of the document. C++ decodes only its first part and has the second one as it is.

## empty-part

Reason: An empty piece of input is not the end of a value. Only the end of the input is.

Example: the pieces `a=1`, an empty one and `&b=2` give `a` = `1` and `b` = `2`.

A value has one leaf for each part and none for its end. A file of 20,000 bytes in a multipart body gives one leaf. C++ can have one more leaf with an empty value for the end.

## value-not-lost

Reason: A value whose decoder ends with an error is examined as well, in addition to the fields of the decoder. This is also so for a second decoder and for a value of more than one part.

Example: a body `a=1&b=…` of 100,000 bytes with the content type multipart gives `a`, `b` and the whole body. C++ has only the body.

## depth-lost

Reason: The depth of a value is the number of values around it. It follows from the nesting alone.

Example: a value after one with many layers has the same depth as it has without this one.

Consent: open

## eighth-layer

Reason: Values are taken apart up to the eighth layer. C++ takes them apart up to the seventh, and a value in the eighth is a leaf as it is.

Example: the text `a&#124;b` repeats itself in each layer with the own name `pipe`. In the field `q` its name ends with `.pipe` eight times. C++ has seven of them.

Consent: open

## nosql-prefix

Reason: For a name with an operator, the decoder gets the value as it is. In addition there is one leaf `<name>=<value>`. C++ puts the name before the text at every level.

Example: `filter[$ne]` with the value `a=1&b=2` gives `filter[$ne]` = `filter[$ne]=a=1&b=2`, `filter[$ne].a` = `1` and `filter[$ne].b` = `2`.

Consent: open
