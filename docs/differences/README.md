# Differences from the C++ parsers

`oas-eval compare` decodes the same inputs as the parsers of the C++ agent and compares the fields. The files in this folder list the differences that are intended, one file for each decoder or part of the engine. In each of them the decoder reports the content of the whole input. Any other difference ends the comparison with exit code 3.

An entry has the id that `oas-eval` prints, a reason and an example of what the decoder reports. `oas-eval` accepts a difference only if the listed entries account for every field of the input. The fields of the decoder must be right for the input, and the fields of C++ must be exactly what the entries make of it. If C++ reports an error, the decoder has to report one too, or a limit: the text is then also examined as it is. If only the decoder reports an error, the entries have to account for this as well, also if all fields are equal.

If C++ finds a field that the decoder does not find in any form, the entry also has a line that starts with `Consent:`. It says `open`, or who agreed and when, such as `name, 2026-12-31`. While a difference that occurs is open, the comparison ends with exit code 4.

An input over a limit of the decoder is no listed difference and not an equal input either. `oas-eval` counts it on its own as `over a limit`, and accepts it only if C++ reports the same fields in the same order up to the limit. If the limit cuts a field, the decoder reports its beginning, and the field of C++ must begin like that. If the input was malformed before the limit, C++ must report exactly the same fields.
