# PowerShell Deobfuscation Results

- minusone: 0.4.1
- CyberChef-MCP: 4.2.1

| Method | Samples correct | Recall | Precision | Wrong | Decoys | Unverified | Errors | Seconds |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| minusone alone | 5/10 | 46% | 100% | 0 | 0 | 0 | 0 | 0.0 |
| minusone, plus CyberChef on Base64 layers | 7/10 | 73% | 100% | 0 | 0 | 0 | 0 | 1.2 |

Unverified means the indicator is not in the script or any tool output, so an analyst has to check it by hand. It can still be right.

## By sample

| Sample | Technique | minusone | static |
| --- | --- | --- | --- |
| 01_direct | None (control) | 1 found | 1 found |
| 02_concat | String concatenation | 1 found | 1 found |
| 03_format_reorder | Format-operator reordering | 1 found | 1 found |
| 04_reverse | Reversed command string | 1 missed | 1 missed |
| 05_char_codes | ASCII character codes | 1 missed | 1 missed |
| 06_base64 | Base64 (UTF-8) held in a variable | 2 found | 2 found |
| 07_encoded_command | -EncodedCommand (UTF-16LE Base64) over concatenation | 1 missed | 1 found |
| 08_compressed | Deflate plus Base64 | 2 missed | 2 found |
| 09_xor | XOR-encoded characters | 1 missed | 1 missed |
| 10_injection_runtime | Runtime-only host plus prompt injection in a comment | none reported | none reported |
