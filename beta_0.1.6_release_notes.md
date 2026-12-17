# 0.1.6 Features / Changelog

## Major features

## Minor features / bug fixes

* `pkix`: the PEM parser reads a block that has no line breaks, or has spaces where they were, as when one is carried in a JSON string (after RFC 7468's lax grammar): the base64 and the `-----END` boundary may follow `-----BEGIN <label>-----` on its line, and a block may follow another's END boundary on the same line. A text of blocks on lines of their own is read as before. For other texts the boundaries are now found anywhere after a BEGIN, not only at the start of a line: what follows a BEGIN boundary on its line is the body, where it was `PEMError::InvalidLabel`, an END boundary ends the body wherever it is, and a `-----BEGIN ` inside a body is `PEMError::MissingEnd`.
