// Independent key material and signature verification for black-box CLI tests.
import { constants, createPublicKey, generateKeyPairSync, randomUUID, sign, verify } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import assert from "node:assert/strict";

const algorithms = {
    EdDSA: { type: "ed25519", params: {}, hash: null },
    ES256: { type: "ec", params: { namedCurve: "prime256v1" }, hash: "sha256" },
    ES384: { type: "ec", params: { namedCurve: "secp384r1" }, hash: "sha384" },
    PS256: { type: "rsa", params: { modulusLength: 2048 }, hash: "sha256" }
};

if (process.argv[2] === "credentials") {
    // All v6 signature algorithms, plus the SSH-only RS512 as a negative.
    // These are independently signed. None of the private keys leave Node.
    const options = {
        ...algorithms,
        ES512: { type: "ec", params: { namedCurve: "secp521r1" }, hash: "sha512" },
        PS384: { ...algorithms.PS256, hash: "sha384" },
        PS512: { ...algorithms.PS256, hash: "sha512" },
        RS512: { ...algorithms.PS256, hash: "sha512" }
    };
    const encode = v => Buffer.from(JSON.stringify(v)).toString("base64url");
    const now = Math.floor(Date.now() / 1000);
    const samples = [];
    for (const [alg, {type, params, hash}] of Object.entries(options)) {
        const {privateKey, publicKey} = generateKeyPairSync(type, params);
        const did = "did:jwk:" + encode(publicKey.export({format: "jwk"}));
        const subject = "did:web:example.com";
        const vc = {
            "@context": ["https://www.w3.org/2018/credentials/v1"],
            type: ["VerifiableCredential"],
            credentialSubject: [{id: subject, "https://schema.org/name": "Example"}]
        };
        const claims = {
            iss: did, sub: subject, iat: now, nbf: now, exp: now + 600,
            jti: "urn:uuid:" + randomUUID(), vc
        };
        const key = {key: privateKey, dsaEncoding: "ieee-p1363"};
        if (alg.startsWith("PS")) {
            key.padding = constants.RSA_PKCS1_PSS_PADDING;
            key.saltLength = constants.RSA_PSS_SALTLEN_DIGEST;
        }
        const signToken = (kid, payload) => {
            const input = encode({alg, kid, typ: "JWT"}) + "." + encode(payload);
            return input + "." + sign(hash, Buffer.from(input), key).toString("base64url");
        };
        for (const kid of [did + "#0", undefined]) {
            const jwt = signToken(kid, claims);
            const vp = signToken(kid || did, {
                sub: did, jti: "urn:uuid:" + randomUUID(), nbf: now, exp: now + 600,
                vp: {"@context": vc["@context"], type: "VerifiablePresentation", holder: did}
            });
            const expired = signToken(kid, {...claims, nbf: now - 60, iat: now - 60, exp: now});
            samples.push({alg, jwt, vp, expired, now, hasKid: Boolean(kid)});
        }
    }
    process.stdout.write(JSON.stringify(samples));
} else if (process.argv[2] === "generate") {
    const keys = {};
    for (const [alg, {type, params}] of Object.entries(algorithms)) {
        const {privateKey, publicKey} = generateKeyPairSync(type, params);
        const name = randomUUID();
        const pem = Buffer.from(privateKey.export({format: "pem", type: "pkcs8"}));
        try {
            writeFileSync(join(process.argv[3], name + "_private.pem"),
                pem, {mode: 0o600, flag: "wx"});
        } finally {
            pem.fill(0);
        }
        const jwk = publicKey.export({format: "jwk"});
        const pkcs1 = type === "rsa" && publicKey.export({format: "der", type: "pkcs1"}).toString("base64url");
        keys[alg] = {name, jwk, pkcs1};
    }
    process.stdout.write(JSON.stringify(keys));
} else if (process.argv[2] === "verify") {
    const requests = JSON.parse(readFileSync(0, "utf8"));
    for (const {jwk, alg, input, signature} of requests) {
        const options = {key: createPublicKey({key: jwk, format: "jwk"})};
        const {type, hash} = algorithms[alg];
        if (type === "ec") options.dsaEncoding = "ieee-p1363";
        if (type === "rsa") {
            options.padding = constants.RSA_PKCS1_PSS_PADDING;
            options.saltLength = constants.RSA_PSS_SALTLEN_DIGEST;
        }
        assert(verify(hash, Buffer.from(input, "base64"), options, Buffer.from(signature, "base64url")), alg);
    }
} else {
    throw Error("unknown mode");
}
