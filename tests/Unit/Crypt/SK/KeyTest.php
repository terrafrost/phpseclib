<?php

/**
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

declare(strict_types=1);

namespace phpseclib4\Tests\Unit\Crypt\SK;

use phpseclib4\Common\Functions\Strings;
use phpseclib4\Crypt\EC;
use phpseclib4\Crypt\PublicKeyLoader;
use phpseclib4\Crypt\SK;
use phpseclib4\Crypt\SK\Formats\Keys\OpenSSH;
use phpseclib4\Crypt\SK\Formats\Keys\PuTTY;
use phpseclib4\Crypt\SK\PrivateKey;
use phpseclib4\Crypt\SK\PublicKey;
use phpseclib4\Exception\BadMethodCallException;
use phpseclib4\Exception\NoKeyLoadedException;
use phpseclib4\Exception\PasswordNeededException;
use phpseclib4\Exception\UnsupportedValueException;
use phpseclib4\Tests\PhpseclibTestCase;

/**
 * Most of the test vectors are from OpenSSH's regress/unittests/sshkey/testdata directory
 */
class KeyTest extends PhpseclibTestCase
{
    // ed25519_sk1.pub
    private const ED25519 = 'sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAICFo/k5LU8863u66YC9eUO2170QduohPURkQnbLa/dczAAAABHNzaDo= ED25519-SK test key #1';
    // ecdsa_sk1.pub
    private const P256 = 'sk-ecdsa-sha2-nistp256@openssh.com AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20AAAAIbmlzdHAyNTYAAABBBGdVPkKOLUMZ7b6rZfS8BOHotic4NX4MmuyEmiuvkaeKlbb1F+5oNezRYHpcF6P104trNVEONCu1XX1CA7px+QUAAAAEc3NoOg== ECDSA-SK test key #1';
    // ecdsa384_sk1.pub
    private const P384 = 'sk-ecdsa-sha2-nistp384@openssh.com AAAAInNrLWVjZHNhLXNoYTItbmlzdHAzODRAb3BlbnNzaC5jb20AAAAIbmlzdHAzODQAAABhBBjsGoEZSZNFncriPKXyVcH+kEWztu2XM9pmMMbOebGBQ53C02cE4d2MaV3Z6GcDLAFb/7Pt2bm8GQ3xxwIwfv9vSyfT3JaaqqIbNS/RxulsHkTpGIaQPVV3nsmJ4Rt4pQAAAARzc2g6 ECDSA384-SK test key #1';

    // ed25519_sk1
    private const ED25519_PRIVATE = '-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAASgAAABpzay1zc2
gtZWQyNTUxOUBvcGVuc3NoLmNvbQAAACAhaP5OS1PPOt7uumAvXlDtte9EHbqIT1EZEJ2y
2v3XMwAAAARzc2g6AAAAuBocY6UaHGOlAAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY2
9tAAAAICFo/k5LU8863u66YC9eUO2170QduohPURkQnbLa/dczAAAABHNzaDoBAAAAQJYq
lGHhFoA25/q8X/rdTqDAb7dhqs4ehhd/w8x99CwiIWj+TktTzzre7rpgL15Q7bXvRB26iE
9RGRCdstr91zMAAAAAAAAAFkVEMjU1MTktU0sgdGVzdCBrZXkgIzEBAgM=
-----END OPENSSH PRIVATE KEY-----';
    // ed25519_sk1_pw (the password is in OpenSSH's testdata/pw)
    private const ED25519_PRIVATE_ENCRYPTED = '-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABDr5R9Yf/
ucEh0Ns6c34tcIAAAAEAAAAAEAAABKAAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29t
AAAAICFo/k5LU8863u66YC9eUO2170QduohPURkQnbLa/dczAAAABHNzaDoAAADA2T6owx
OSgKz4DvLnS3UJ/renbuew5mbkIWB1/y8xd3y5Usm08iUCAlKxep9dVRQvmyoTrc/7rHOM
DkokNw+WgKambnlYT/9QfqViZ9iCBtbdmhLM6ksUCgQefvquRyXoJxlWstjXUll6Ru+ZbT
H//Ss8C1bYtAiXR68OQ+rhDrvQxA9P8J1sGIlkuV3h8YXddSpyBW2Sn0LTHHBXYZo86cXZ
G4Lnc8aGYm65eqdHgkfRmht3eS8DTdzEBfBNH5Ml
-----END OPENSSH PRIVATE KEY-----';
    // ecdsa_sk1
    private const P256_PRIVATE = '-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAfwAAACJzay1lY2
RzYS1zaGEyLW5pc3RwMjU2QG9wZW5zc2guY29tAAAACG5pc3RwMjU2AAAAQQRnVT5Cji1D
Ge2+q2X0vATh6LYnODV+DJrshJorr5GnipW29RfuaDXs0WB6XBej9dOLazVRDjQrtV19Qg
O6cfkFAAAABHNzaDoAAAGQuPdnP7j3Zz8AAAAic2stZWNkc2Etc2hhMi1uaXN0cDI1NkBv
cGVuc3NoLmNvbQAAAAhuaXN0cDI1NgAAAEEEZ1U+Qo4tQxntvqtl9LwE4ei2Jzg1fgya7I
SaK6+Rp4qVtvUX7mg17NFgelwXo/XTi2s1UQ40K7VdfUIDunH5BQAAAARzc2g6AQAAAOMt
LS0tLUJFR0lOIEVDIFBSSVZBVEUgS0VZLS0tLS0KTUhjQ0FRRUVJRURmVFB4YzA0alN5Zk
Z5NlhoV1pTVlpzcnU5ZFlaSVpTOWhjeVFhcDlVT29Bb0dDQ3FHU000OQpBd0VIb1VRRFFn
QUVaMVUrUW80dFF4bnR2cXRsOUx3RTRlaTJKemcxZmd5YTdJU2FLNitScDRxVnR2VVg3bW
cxCjdORmdlbHdYby9YVGkyczFVUTQwSzdWZGZVSUR1bkg1QlE9PQotLS0tLUVORCBFQyBQ
UklWQVRFIEtFWS0tLS0tCgAAAAAAAAAURUNEU0EtU0sgdGVzdCBrZXkgIzEBAgMEBQ==
-----END OPENSSH PRIVATE KEY-----';
    // ecdsa384_sk1
    private const P384_PRIVATE = '-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAnwAAACJzay1lY2
RzYS1zaGEyLW5pc3RwMzg0QG9wZW5zc2guY29tAAAACG5pc3RwMzg0AAAAYQQY7BqBGUmT
RZ3K4jyl8lXB/pBFs7btlzPaZjDGznmxgUOdwtNnBOHdjGld2ehnAywBW/+z7dm5vBkN8c
cCMH7/b0sn09yWmqqiGzUv0cbpbB5E6RiGkD1Vd57JieEbeKUAAAAEc3NoOgAAAfDarckh
2q3JIQAAACJzay1lY2RzYS1zaGEyLW5pc3RwMzg0QG9wZW5zc2guY29tAAAACG5pc3RwMz
g0AAAAYQQY7BqBGUmTRZ3K4jyl8lXB/pBFs7btlzPaZjDGznmxgUOdwtNnBOHdjGld2ehn
AywBW/+z7dm5vBkN8ccCMH7/b0sn09yWmqqiGzUv0cbpbB5E6RiGkD1Vd57JieEbeKUAAA
AEc3NoOgEAAAEgLS0tLS1CRUdJTiBFQyBQUklWQVRFIEtFWS0tLS0tCk1JR2tBZ0VCQkRC
OCtld1BWblVJclJrZUEvNjhaRUx6NHNqTEd1NkdZWGVBMUNqbE5aNDV6ckM4L3BmU2JNeD
YKSGRVSDh1R1dzUHFnQndZRks0RUVBQ0toWkFOaUFBUVk3QnFCR1VtVFJaM0s0anlsOGxY
Qi9wQkZzN2J0bHpQYQpaakRHem5teGdVT2R3dE5uQk9IZGpHbGQyZWhuQXl3QlcvK3o3ZG
01dkJrTjhjY0NNSDcvYjBzbjA5eVdtcXFpCkd6VXYwY2JwYkI1RTZSaUdrRDFWZDU3Smll
RWJlS1U9Ci0tLS0tRU5EIEVDIFBSSVZBVEUgS0VZLS0tLS0KAAAAAAAAABdFQ0RTQTM4NC
1TSyB0ZXN0IGtleSAjMQECAwQF
-----END OPENSSH PRIVATE KEY-----';

    public function tearDown(): void
    {
        OpenSSH::setComment('phpseclib-generated-key');
        PuTTY::setComment('phpseclib-generated-key');
        parent::tearDown();
    }

    /**
     * Returns the decoded blob of an OpenSSH formatted key
     */
    private static function blob(string $key): string
    {
        return base64_decode(explode(' ', $key)[1]);
    }

    /**
     * Returns an OpenSSH formatted key for the given blob
     */
    private static function key(string $blob, ?string $type = null): string
    {
        if (!isset($type)) {
            $temp = $blob;
            [$type] = Strings::unpackSSH2('s', $temp);
        }
        return $type . ' ' . base64_encode($blob) . ' comment';
    }

    /**
     * Asserts that a key can't be loaded either by PublicKeyLoader or by SK
     */
    private function assertNotLoadable(string $key, string $message): void
    {
        try {
            SK::load($key);
            $this->fail("SK::load() should have failed: $message");
        } catch (NoKeyLoadedException) {
            $this->addToAssertionCount(1);
        }
        try {
            PublicKeyLoader::loadPublicKey($key);
            $this->fail("PublicKeyLoader::loadPublicKey() should have failed: $message");
        } catch (NoKeyLoadedException) {
            $this->addToAssertionCount(1);
        }
    }

    public function testFingerprints(): void
    {
        $vectors = [
            // ed25519_sk1.fp, ecdsa_sk1.fp and ecdsa384_sk1.fp
            self::ED25519 => 'SHA256:6WZVJ44bqhAWLVP4Ns0TDkoSQSsZo/h2K+mEvOaNFbw',
            self::P256 => 'SHA256:Go7HO0CVPYG+BSDSk9ZUJBKGSrtBExp6obTa9iqzIUo',
            self::P384 => 'SHA256:5bOPIZt8mDQq1kn1opvCLd6gS372BeBv9UjTBewwRMs',
            // ed25519_sk2.fp and ecdsa_sk2.fp
            'sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIBXx+7VJzfVAsrZH/MY903e97nG4W8NzuYQBbFtoj5hzAAAABHNzaDo= ED25519-SK test key #2' =>
                'SHA256:b9BVPS5vuU4yu/FgweojLLg6zbfmBBoWLUgibdxxsoo',
            'sk-ecdsa-sha2-nistp256@openssh.com AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20AAAAIbmlzdHAyNTYAAABBBJOX5JHqtOCU5mZxCQK0nc936VaKd7Oj+AeTihl1lxNCyYRizvroGVYa4HYHPepBEtrpxew/7gr2QCMAnvN2gVQAAAAEc3NoOg== ECDSA-SK test key #2' =>
                'SHA256:pz8VkgtRY3r50F4zSuzRlmq9c6vPTpJXLKKOgkyUcKE',
        ];
        foreach ($vectors as $key => $fingerprint) {
            $key = PublicKeyLoader::loadPublicKey($key);
            $this->assertInstanceOf(PublicKey::class, $key);
            $this->assertSame($fingerprint, 'SHA256:' . $key->getFingerprint('sha256'));
        }
    }

    public function testAttributes(): void
    {
        $key = PublicKeyLoader::loadPublicKey(self::ED25519);
        $this->assertInstanceOf(PublicKey::class, $key);
        $this->assertSame('sk-ssh-ed25519@openssh.com', $key->getKeyType());
        $this->assertSame('ssh:', $key->getApplication());
        $this->assertSame('Ed25519', $key->getCurve());
        $this->assertSame('OpenSSH', $key->getLoadedFormat());
        $this->assertSame('ED25519-SK test key #1', $key->getComment());

        $key = PublicKeyLoader::loadPublicKey(self::P256);
        $this->assertInstanceOf(PublicKey::class, $key);
        $this->assertSame('sk-ecdsa-sha2-nistp256@openssh.com', $key->getKeyType());
        $this->assertSame('ssh:', $key->getApplication());
        $this->assertSame('secp256r1', $key->getCurve());

        $key = PublicKeyLoader::loadPublicKey(self::P384);
        $this->assertInstanceOf(PublicKey::class, $key);
        $this->assertSame('sk-ecdsa-sha2-nistp384@openssh.com', $key->getKeyType());
        $this->assertSame('secp384r1', $key->getCurve());
    }

    public function testKeyWithoutComment(): void
    {
        $key = SK::load(explode(' ', self::ED25519)[1]);
        $this->assertInstanceOf(PublicKey::class, $key);
        $this->assertSame('ssh:', $key->getApplication());
    }

    public function testOpenSSHRoundTrip(): void
    {
        foreach ([self::ED25519, self::P256, self::P384] as $original) {
            $key = PublicKeyLoader::loadPublicKey($original);
            $comment = explode(' ', $original, 3)[2];
            $this->assertSame($original, $key->toString('OpenSSH', ['comment' => $comment]));
            $this->assertSame(self::blob($original), $key->toString('OpenSSH', ['binary' => true]));
        }
    }

    public function testDefaultFormatIsOpenSSH(): void
    {
        OpenSSH::setComment('test');
        $key = PublicKeyLoader::loadPublicKey(self::ED25519);
        $this->assertInstanceOf(PublicKey::class, $key);
        $expected = explode(' ', self::ED25519)[0] . ' ' . explode(' ', self::ED25519)[1] . ' test';
        $this->assertSame($expected, $key->toString());
        $this->assertSame($expected, "$key");
    }

    public function testRFC4716FromSSHKeygen(): void
    {
        // ssh-keygen -e -f ed25519_sk1.pub
        $key = PublicKeyLoader::loadPublicKey('---- BEGIN SSH2 PUBLIC KEY ----
Comment: "256-bit ED25519-SK, converted by root@vm from OpenSSH"
AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAICFo/k5LU8863u66YC9eUO2170
QduohPURkQnbLa/dczAAAABHNzaDo=
---- END SSH2 PUBLIC KEY ----');
        $this->assertInstanceOf(PublicKey::class, $key);
        $this->assertSame('PuTTY', $key->getLoadedFormat());
        $this->assertSame(self::blob(self::ED25519), $key->toString('OpenSSH', ['binary' => true]));

        // ssh-keygen -e -f ecdsa_sk1.pub
        $key = PublicKeyLoader::loadPublicKey('---- BEGIN SSH2 PUBLIC KEY ----
Comment: "256-bit ECDSA-SK, converted by root@vm from OpenSSH"
AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20AAAAIbmlzdHAyNTYAAA
BBBGdVPkKOLUMZ7b6rZfS8BOHotic4NX4MmuyEmiuvkaeKlbb1F+5oNezRYHpcF6P104tr
NVEONCu1XX1CA7px+QUAAAAEc3NoOg==
---- END SSH2 PUBLIC KEY ----');
        $this->assertInstanceOf(PublicKey::class, $key);
        $this->assertSame(self::blob(self::P256), $key->toString('OpenSSH', ['binary' => true]));
    }

    public function testRFC4716RoundTrip(): void
    {
        PuTTY::setComment('test');
        foreach ([self::ED25519, self::P256, self::P384] as $original) {
            $key = PublicKeyLoader::loadPublicKey($original);
            $rfc4716 = $key->toString('PuTTY');
            $this->assertStringStartsWith("---- BEGIN SSH2 PUBLIC KEY ----\r\nComment: \"test\"\r\n", $rfc4716);

            $key = PublicKeyLoader::loadPublicKey($rfc4716);
            $this->assertInstanceOf(PublicKey::class, $key);
            $this->assertSame(self::blob($original), $key->toString('OpenSSH', ['binary' => true]));
        }
    }

    public function testCustomApplicationIsPreserved(): void
    {
        $blob = self::blob(self::ED25519);
        // replace "ssh:" with "ssh:test"
        $blob = substr($blob, 0, -8) . Strings::packSSH2('s', 'ssh:test');
        $key = PublicKeyLoader::loadPublicKey(self::key($blob));
        $this->assertInstanceOf(PublicKey::class, $key);
        $this->assertSame('ssh:test', $key->getApplication());
        $this->assertSame($blob, $key->toString('OpenSSH', ['binary' => true]));

        $key = PublicKeyLoader::loadPublicKey($key->toString('PuTTY'));
        $this->assertInstanceOf(PublicKey::class, $key);
        $this->assertSame('ssh:test', $key->getApplication());

        // the application is part of the fingerprint
        $this->assertNotSame(
            PublicKeyLoader::loadPublicKey(self::ED25519)->getFingerprint('sha256'),
            $key->getFingerprint('sha256')
        );
    }

    public function testEmbeddedKey(): void
    {
        $sk = PublicKeyLoader::loadPublicKey(self::ED25519);
        $this->assertInstanceOf(PublicKey::class, $sk);
        $ec = $sk->getEmbeddedKey();
        $this->assertSame(
            Strings::packSSH2('ss', 'ssh-ed25519', base64_decode('IWj+TktTzzre7rpgL15Q7bXvRB26iE9RGRCdstr91zM=')),
            $ec->toString('OpenSSH', ['binary' => true])
        );
        // the underlying key has a different fingerprint than the security key
        $this->assertNotSame($sk->getFingerprint('sha256'), $ec->getFingerprint('sha256'));

        $sk = PublicKeyLoader::loadPublicKey(self::P256);
        $this->assertInstanceOf(PublicKey::class, $sk);
        $ec = $sk->getEmbeddedKey();
        $this->assertSame('secp256r1', $ec->getCurve());
        $this->assertStringStartsWith('-----BEGIN PUBLIC KEY-----', $ec->toString('PKCS8'));
    }

    public function testLossyFormatsThrow(): void
    {
        $key = PublicKeyLoader::loadPublicKey(self::P256);
        foreach (['PKCS8', 'PKCS1', 'JWK', 'XML', 'libsodium'] as $format) {
            try {
                $key->toString($format);
                $this->fail("$format should not be supported");
            } catch (UnsupportedValueException $e) {
                $this->assertStringContainsString('getEmbeddedKey()', $e->getMessage());
            }
        }
    }

    public function testVerifyThrows(): void
    {
        $key = PublicKeyLoader::loadPublicKey(self::ED25519);
        $this->expectException(BadMethodCallException::class);
        $key->verify('message', 'signature');
    }

    public function testOrdinaryKeysAreUnaffected(): void
    {
        $plain = EC::createKey('Ed25519')->getPublicKey()->toString('OpenSSH');
        $this->assertInstanceOf(EC\PublicKey::class, PublicKeyLoader::loadPublicKey($plain));
        $this->assertNotLoadableBySK($plain);

        $plain = EC::createKey('nistp256')->getPublicKey()->toString('OpenSSH');
        $this->assertInstanceOf(EC\PublicKey::class, PublicKeyLoader::loadPublicKey($plain));
        $this->assertNotLoadableBySK($plain);
    }

    private function assertNotLoadableBySK(string $key): void
    {
        try {
            SK::load($key);
            $this->fail('SK::load() should not load ordinary keys');
        } catch (NoKeyLoadedException) {
            $this->addToAssertionCount(1);
        }
    }

    public function testPrivateKeys(): void
    {
        $vectors = [
            [self::ED25519_PRIVATE, self::ED25519, 'ED25519-SK test key #1', 64, '5f36839c7a5620bc1ae4d70a01b969696cc86acb177c686e12dc8d6dc34887fd'],
            [self::P256_PRIVATE, self::P256, 'ECDSA-SK test key #1', 227, '6cb19b1e21520f0cf5109d4c7b720cf88a9ab15e1123683841e315fb3f829ccb'],
            [self::P384_PRIVATE, self::P384, 'ECDSA384-SK test key #1', 288, null],
        ];
        foreach ($vectors as [$private, $public, $comment, $keyHandleLength, $keyHandleHash]) {
            $key = PublicKeyLoader::loadPrivateKey($private);
            $this->assertInstanceOf(PrivateKey::class, $key);
            $this->assertSame(explode(' ', $public)[0], $key->getKeyType());
            $this->assertSame('ssh:', $key->getApplication());
            $this->assertSame($comment, $key->getComment());
            $this->assertSame(PrivateKey::USER_PRESENCE_REQUIRED, $key->getFlags());
            $this->assertSame($keyHandleLength, strlen($key->getKeyHandle()));
            if (isset($keyHandleHash)) {
                $this->assertSame($keyHandleHash, hash('sha256', $key->getKeyHandle()));
            }

            $publicKey = $key->getPublicKey();
            $this->assertSame(self::blob($public), $publicKey->toString('OpenSSH', ['binary' => true]));
            $this->assertSame(
                PublicKeyLoader::loadPublicKey($public)->getFingerprint('sha256'),
                $publicKey->getFingerprint('sha256')
            );
        }
    }

    public function testEncryptedPrivateKey(): void
    {
        $key = PublicKeyLoader::loadPrivateKey(self::ED25519_PRIVATE_ENCRYPTED, 'mekmitasdigoat');
        $this->assertInstanceOf(PrivateKey::class, $key);
        $this->assertSame(self::blob(self::ED25519), $key->getPublicKey()->toString('OpenSSH', ['binary' => true]));
        $unencrypted = PublicKeyLoader::loadPrivateKey(self::ED25519_PRIVATE);
        $this->assertInstanceOf(PrivateKey::class, $unencrypted);
        $this->assertSame($unencrypted->getKeyHandle(), $key->getKeyHandle());

        $this->expectException(PasswordNeededException::class);
        PublicKeyLoader::loadPrivateKey(self::ED25519_PRIVATE_ENCRYPTED);
    }

    public function testPrivateKeyRoundTrip(): void
    {
        foreach ([self::ED25519_PRIVATE, self::P256_PRIVATE, self::P384_PRIVATE] as $original) {
            $key = PublicKeyLoader::loadPrivateKey($original);
            $this->assertInstanceOf(PrivateKey::class, $key);
            $decode = fn (string $key): string => base64_decode(preg_replace('#-----[^-]+-----|\s#', '', $key));
            $a = $decode($original);
            $b = $decode($key->toString('OpenSSH', ['comment' => $key->getComment()]));
            $this->assertSame(strlen($a), strlen($b));
            // the only difference should be the randomly generated checkints
            $diff = [];
            for ($i = 0; $i < strlen($a); $i++) {
                if ($a[$i] !== $b[$i]) {
                    $diff[] = $i;
                }
            }
            $this->assertLessThanOrEqual(8, count($diff));
            if (count($diff)) {
                $this->assertLessThan(8, max($diff) - min($diff));
            }

            // a single bcrypt round keeps the test fast
            $encrypted = $key->withPassword('password')->toString('OpenSSH', ['rounds' => 1]);
            $this->assertStringContainsString('-----BEGIN OPENSSH PRIVATE KEY-----', $encrypted);
            $reloaded = SK::loadPrivateKey($encrypted, 'password');
            $this->assertInstanceOf(PrivateKey::class, $reloaded);
            $this->assertSame($key->getKeyHandle(), $reloaded->getKeyHandle());
            $this->assertSame($key->getFlags(), $reloaded->getFlags());
            $this->assertSame(
                $key->getPublicKey()->toString('OpenSSH', ['binary' => true]),
                $reloaded->getPublicKey()->toString('OpenSSH', ['binary' => true])
            );
        }
    }

    public function testPrivateKeyCannotSign(): void
    {
        $key = PublicKeyLoader::loadPrivateKey(self::ED25519_PRIVATE);
        $this->expectException(BadMethodCallException::class);
        $key->sign('message');
    }

    public function testPrivateKeyFormats(): void
    {
        $key = PublicKeyLoader::loadPrivateKey(self::P256_PRIVATE);
        foreach (['PuTTY', 'PKCS8', 'PKCS1'] as $format) {
            try {
                $key->toString($format);
                $this->fail("$format should not be supported for private keys");
            } catch (UnsupportedValueException) {
                $this->addToAssertionCount(1);
            }
        }
    }

    public function testPrivateKeyIsNotAPublicKey(): void
    {
        $this->expectException(NoKeyLoadedException::class);
        PublicKeyLoader::loadPublicKey(self::ED25519_PRIVATE);
    }

    /**
     * Builds an unencrypted OpenSSH private key
     */
    private static function privateKey(string $public, string $private): string
    {
        $padded = Strings::packSSH2('NN', 1, 1) . $private;
        for ($i = 1; strlen($padded) % 8; $i++) {
            $padded .= chr($i);
        }
        return "-----BEGIN OPENSSH PRIVATE KEY-----\n" .
            chunk_split(base64_encode("openssh-key-v1\0" . Strings::packSSH2('sssNss', 'none', 'none', '', 1, $public, $padded)), 70, "\n") .
            "-----END OPENSSH PRIVATE KEY-----\n";
    }

    public function testMalformedPrivateKeys(): void
    {
        $ed = self::blob(self::ED25519);
        $p256 = self::blob(self::P256);
        $other = substr($ed, 0, -8) . Strings::packSSH2('s', 'ssh:other');
        $suffix = Strings::packSSH2('Csss', 1, 'handle', '', 'comment');

        // sanity check the helper
        $key = PublicKeyLoader::loadPrivateKey(self::privateKey($ed, $ed . $suffix));
        $this->assertInstanceOf(PrivateKey::class, $key);
        $this->assertSame('handle', $key->getKeyHandle());

        $cases = [
            'private section has a different key type' => self::privateKey($ed, $p256 . $suffix),
            'private section has a different application' => self::privateKey($ed, $other . $suffix),
            'public section has trailing data' => self::privateKey($ed . "\0", $ed . $suffix),
            'missing reserved and comment' => self::privateKey($ed, $ed . Strings::packSSH2('Cs', 1, 'handle')),
            'missing flags' => self::privateKey($ed, $ed),
            'invalid padding' => self::privateKey($ed, $ed . $suffix . "\0\0\0"),
        ];
        foreach ($cases as $message => $key) {
            $this->assertNotLoadable($key, $message);
        }
    }

    public function testMalformedKeys(): void
    {
        $ed = self::blob(self::ED25519);
        $p256 = self::blob(self::P256);
        $p384 = self::blob(self::P384);

        $edPoint = base64_decode('IWj+TktTzzre7rpgL15Q7bXvRB26iE9RGRCdstr91zM=');
        $temp = $p256;
        [, , $p256Point] = Strings::unpackSSH2('ssss', $temp);
        $temp = $p384;
        [, , $p384Point] = Strings::unpackSSH2('ssss', $temp);

        $cases = [
            'truncated by one byte' => self::key(substr($ed, 0, -1), 'sk-ssh-ed25519@openssh.com'),
            'truncated in the middle of the point' => self::key(substr($p256, 0, 60), 'sk-ecdsa-sha2-nistp256@openssh.com'),
            'missing application (ed25519)' => self::key(Strings::packSSH2('ss', 'sk-ssh-ed25519@openssh.com', $edPoint)),
            'missing application (ecdsa)' => self::key(Strings::packSSH2('sss', 'sk-ecdsa-sha2-nistp256@openssh.com', 'nistp256', $p256Point)),
            'trailing NUL byte' => self::key($ed . "\0"),
            'trailing string' => self::key($ed . Strings::packSSH2('s', 'extra')),
            'trailing data (ecdsa)' => self::key($p256 . Strings::packSSH2('s', 'extra')),
            'outer type does not match inner type' => self::key($ed, 'sk-ecdsa-sha2-nistp256@openssh.com'),
            'ordinary outer type with sk blob' => self::key($ed, 'ssh-ed25519'),
            'nistp384 curve in a nistp256 key' => self::key(Strings::packSSH2('ssss', 'sk-ecdsa-sha2-nistp256@openssh.com', 'nistp384', $p384Point, 'ssh:')),
            'nistp256 curve name with a nistp384 point' => self::key(Strings::packSSH2('ssss', 'sk-ecdsa-sha2-nistp256@openssh.com', 'nistp256', $p384Point, 'ssh:')),
            'nistp521 curve' => self::key(Strings::packSSH2('ssss', 'sk-ecdsa-sha2-nistp521@openssh.com', 'nistp521', $p384Point, 'ssh:')),
            'unsupported type' => self::key(Strings::packSSH2('sss', 'sk-ssh-ed448@openssh.com', $edPoint, 'ssh:')),
            'short ed25519 key' => self::key(Strings::packSSH2('sss', 'sk-ssh-ed25519@openssh.com', substr($edPoint, 0, 31), 'ssh:')),
            'long ed25519 key' => self::key(Strings::packSSH2('sss', 'sk-ssh-ed25519@openssh.com', $edPoint . "\0", 'ssh:')),
            'compressed ecdsa point' => self::key(Strings::packSSH2('ssss', 'sk-ecdsa-sha2-nistp256@openssh.com', 'nistp256', chr(2 + (ord($p256Point[64]) & 1)) . substr($p256Point, 1, 32), 'ssh:')),
            'ecdsa point at infinity' => self::key(Strings::packSSH2('ssss', 'sk-ecdsa-sha2-nistp256@openssh.com', 'nistp256', "\0", 'ssh:')),
            'ecdsa point not on the curve' => self::key(Strings::packSSH2('ssss', 'sk-ecdsa-sha2-nistp256@openssh.com', 'nistp256', substr($p256Point, 0, -1) . chr(ord($p256Point[64]) ^ 1), 'ssh:')),
            'NUL byte in the application' => self::key(Strings::packSSH2('sss', 'sk-ssh-ed25519@openssh.com', $edPoint, "ssh:\0evil")),
            'length field larger than the blob' => self::key(substr($ed, 0, -8) . "\0\0\1\0ssh:", 'sk-ssh-ed25519@openssh.com'),
        ];

        foreach ($cases as $message => $key) {
            $this->assertNotLoadable($key, $message);
        }

        // RFC 4716 goes through the same validation
        $this->assertNotLoadable(
            "---- BEGIN SSH2 PUBLIC KEY ----\r\nComment: \"test\"\r\n" .
            chunk_split(base64_encode($ed . "\0"), 64, "\r\n") .
            '---- END SSH2 PUBLIC KEY ----',
            'trailing data in RFC 4716 key'
        );
    }
}
