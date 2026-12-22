
## miden::core::stark::security_descriptor
| Procedure | Description |
| ----------- | ------------- |
| commit | Commits the complete 32-felt security descriptor at the eight-felt-aligned address `src`.<br />Publishes those same felts in the advice map under the returned Eidos digest. The caller<br />must initialize the entire record, including the unused cells of the parameter suffix.<br /><br />Inputs:  [src, ...]<br />Outputs: [descriptor_digest(4), ...]<br /> |
| open | Opens the verifier's descriptor commitment into 32 felts at the eight-felt-aligned address<br />`dst`. Checks the advice-map entry's length and hashes the record as it is written.<br />Only a successful return authenticates the felts against the digest. The caller must<br />obtain that digest from a successful verifier and check the fields it relies on.<br /><br />Inputs:  [descriptor_digest(4), dst, ...]<br />Outputs: [...]<br /> |
