# Verifying envelopes from an external source

Choose the public keys and the expected payload type from your application's
trust policy before accepting an envelope.

```php
use K2gl\Dsse\EcdsaP256Verifier;
use K2gl\Dsse\Envelope;

$envelope = Envelope::fromJson($json);
$payload = $envelope->verify(EcdsaP256Verifier::fromPem($trustedPublicKey));

if ($envelope->payloadType !== 'application/vnd.in-toto+json') {
    throw new UnexpectedValueException('Unexpected payload type');
}

$statement = json_decode($payload, true, 512, JSON_THROW_ON_ERROR);
```

The `keyid` in an envelope is supplied by its producer. Resolve verifiers from
trusted configuration. The successful verification binds both the payload bytes
and the payload type to a supplied public key. The application must still validate
the decoded statement against its expected schema and policy.

For key rotation, pass the currently trusted verifiers together to `verify()`.
The envelope is accepted when one signature matches one verifier. Applications
that require a threshold of independent signatures need an additional policy.

See [interoperability](../README.md#interoperability) for checking signatures
against independent implementations.
