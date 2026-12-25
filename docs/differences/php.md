# Differences in serialised PHP

One id stands for the place where the difference begins. After a class with data, it also says whether C++ finds a field that the decoder does not report. If the fields are the same and only the decoder reports `Malformed`, the entry stands for this error.

## php-count

Reason: The decoder compares the count of a container with its elements at the end of the container, and reads on if they differ. Every element is reported, and a key without a value is reported with an empty value. The input counts as malformed.

Example: `a:1:{i:0;s:1:"x";i:1;i:2;}` gives `0` = `x` and `1` = `2`, not only `0` = `x`.

Consent: open

## php-top-level

Reason: The decoder reads all values at the top level, also a container or a Boolean after a container has ended there, and what follows a `}` without a container. The input counts as malformed.

Example: `a:1:{i:0;i:1;}a:1:{i:2;i:3;}` gives `0` = `1` and `2` = `3`, not only `0` = `1`.

Consent: open

## php-class

Reason: The data of a class is reported as a whole if it is malformed, and reading goes on after the class. An input with such a class always counts as malformed.

Example: `C:3:"Foo":5:{i:1;}}` gives `Foo` with an empty value, `Integer` = `1` and `Foo` = `i:1;}`.

## php-class-field

Reason: As `php-class`, but C++ finds a field that the decoder does not report with this path and value. After a class of length 0, C++ takes the `}` and one more byte of any kind, and reads on. The decoder ends the class at the `}` and stops at the next byte if no value can begin there. If the next byte is a `}`, the decoder ends the container around the class there, and the values after it have other paths. The input counts as malformed, so its text is also examined as it is.

Example: `C:3:"Foo":0:{}xi:1;` gives `Foo` with an empty value, not also `Integer` = `1`.

Consent: open
