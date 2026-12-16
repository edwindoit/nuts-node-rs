// Independent key material and signature verification for black-box CLI tests.
import { constants, createPublicKey, generateKeyPairSync, randomUUID, verify } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import assert from "node:assert/strict";

const algorithms = {
    EdDSA: { type: "ed25519", params: {}, hash: null },
    ES256: { type: "ec", params: { namedCurve: "prime256v1" }, hash: "sha256" },
    ES384: { type: "ec", params: { namedCurve: "secp384r1" }, hash: "sha384" },
    PS256: { type: "rsa", params: { modulusLength: 2048 }, hash: "sha256" }
};

if (process.argv[2] === "generate") {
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
