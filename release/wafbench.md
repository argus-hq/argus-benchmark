# WAF-Bench

Not copied here - the dataset ships no licence file. Fetch it yourself from Hugging Face: dataset `netgoat-ai/WAF-Bench`, file `test.jsonl` (77 rows, sha256 `0065adf48f29f82c50652e788a8f89b418dd66888d32853dd3a79aa57c7b27f0` in the copy these numbers were read on).

Write one decision per row with id `wafbench:<n>`, where n is the row's 0-based line among the file's non-empty lines, and pass the file to `score --wafbench`.
