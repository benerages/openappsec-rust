# Differences in serialised PHP

One id stands for the place where the difference begins. If the fields are the same, the input counts as equal, also if only the decoder reports `Malformed`.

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
