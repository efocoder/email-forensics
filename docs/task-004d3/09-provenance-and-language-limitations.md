# Provenance and limitations

Text observations preserve a bounded excerpt (the truncation flag is explicit) and UTF-8 byte start/end within the named decoded representation (`utf8_byte_in_decoded_representation`, end-exclusive). The source reference currently identifies the MIME/header evidence scope; it is not an original encoded byte mapping. Finding source references are deduplicated by reference ID, while supporting artefacts retain observation excerpts and MIME part IDs.

D.4 remains required to map decoded coordinates to source bytes across transfer decoding, charset conversion, HTML entity processing and Unicode. The current pattern set is initial English only. It uses bounded regular expressions and sentence/paragraph co-occurrence, without a general language parser. Patterns can miss paraphrases and misread context. Unsupported or undecodable content marks examination incomplete; a no-match result is not a legitimacy assessment.
