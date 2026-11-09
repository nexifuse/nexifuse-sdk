# The `did:nxid` method

`did:nxid` names a person, organization, agent or service in NexiFuse. An NXID is
permanent: it never changes, while the keys behind it can be added, replaced or retired.
Every receipt the SDK issues names its actor, subject and approvers by NXID.

## Syntax

```
nxid-did    = "did:nxid:" nxid
nxid        = 8HEXDIG "-" 4HEXDIG "-" 4HEXDIG "-" 4HEXDIG "-" 12HEXDIG   ; lowercase
key-id      = nxid-did "#" 1*( ALPHA / DIGIT / "-" / "_" / "." )
```

The `nxid` is a UUID ([RFC 9562](https://www.rfc-editor.org/rfc/rfc9562)) in lowercase.

```
did:nxid:3f6c1a2e-8b4d-4c1e-9a7f-2d5e8c0b1a94
did:nxid:3f6c1a2e-8b4d-4c1e-9a7f-2d5e8c0b1a94#key-1
```

- An issuer creates a new NXID as a **random (version 4) UUID**.
- The NXID carries **no meaning**: not a name, role, organization or medical fact. Roles
  are stated in the receipt (`actor.role`), never in the identifier, so an NXID reveals
  nothing about the person and stays correct when their role changes.
- Examples, tests and test vectors in this repository use name-derived (version 5) UUIDs
  so that they stay stable between runs. They are still valid NXIDs.

## DID document

```json
{
  "id": "did:nxid:3f6c1a2e-8b4d-4c1e-9a7f-2d5e8c0b1a94",
  "verificationMethod": [
    {
      "id": "did:nxid:3f6c1a2e-8b4d-4c1e-9a7f-2d5e8c0b1a94#key-1",
      "controller": "did:nxid:3f6c1a2e-8b4d-4c1e-9a7f-2d5e8c0b1a94",
      "publicKeyPem": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n",
      "alg": "EdDSA"
    }
  ]
}
```

This is the `DidDocument` type of `@nexifuse/sdk`.

## Operations

- **Create.** The issuer (a NexiFuse Core or Hub deployment) generates the NXID and the
  first key pair, and records the DID document in its DID registry.
- **Resolve.** A verifier looks up a DID document or key id through a `DidResolver`.
  Resolution can be fully offline: an evidence bundle carries a snapshot of the documents
  it needs (`InMemoryDidResolver.fromSnapshot()`).
- **Update (key rotation).** Add a verification method with a new key id (`#key-2`) and
  sign new receipts with it. Keep the old method in the document so that receipts signed
  earlier still verify.
- **Deactivate.** The registry stops issuing documents for the NXID. A key known to be
  compromised is removed; receipts signed with it then fail verification, which is the
  intended, fail-closed result.

## Security and privacy

- Verification trusts only the resolver and issuer list the verifier supplies. Resolving
  an NXID through an untrusted resolver proves nothing.
- One NXID per person links that person's receipts together. Share receipts only with
  parties who may see that link.
- The NXID never contains PHI, and must not be derived from PHI (for example, a hash of a
  medical record number), because such values can be guessed and reversed.

