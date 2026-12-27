# Policies of the verifier

What this service decides when the norm leaves the decision to the relying party. The code that applies each rule is next to it.

## Data

| Subject | Rule | Norm |
|---|---|---|
| What it asks for | Only the credentials and claims of an intended use of the register (`verifier/registration.go`). Each request carries the certificate of that use | ARF RPRC_21, Reg_10a |
| Who receives it | Only the application that made the session, with its own secret and the token of the session. Applications of one entity: this service is not an intermediary, and must not serve another organization | ARF RPI_01, RPI_08 |
| How long | Verified claims are in memory for 5 minutes at most. A login deletes them on delivery. Nothing goes to disk or to the logs | ARF OIA_16, RPI_10 |
| Unique elements | The key of the holder, the status entry and the signatures never leave the service. The `sub` of a login is random | ARF OIA_16 |
| Deletion requests | To the support address of the service, and complaints to the data protection authority. Both are in the register and in the registration certificate that the wallet receives. As nothing is stored, the answer is that there is nothing to delete here; the application answers for what it keeps | TS7, ARF RPRC_11, RPRC_12 |

## Status of a credential

| Case | Decision | Reason |
|---|---|---|
| Revoked or suspended | Refused | ARF VCR_13 |
| No status, valid for 24 hours or less | Accepted | It expires before a revocation would arrive (VCR_01b) |
| No status, valid for longer | Refused | Nobody can say whether it is revoked (VCR_14) |
| The list cannot be read | Refused | A person can try again; a revoked credential must not pass |
| A list in memory | Good for 5 minutes at most | VCR_15 |

## Registration

Without the registration certificate of the intended use there is no request. The last certificate is good while the registrar does not answer, until it expires (30 days). A use that the registrar does not have any more stops within one hour.
