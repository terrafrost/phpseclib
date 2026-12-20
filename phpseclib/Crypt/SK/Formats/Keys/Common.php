<?php

/**
 * Generic SK Key Parsing Helper functions
 *
 * PHP version 8.1+
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 * @link      https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.u2f
 */

declare(strict_types=1);

namespace phpseclib4\Crypt\SK\Formats\Keys;

use phpseclib4\Common\Functions\Strings;
use phpseclib4\Crypt\{EC, SK};
use phpseclib4\Exception\UnexpectedValueException;

/**
 * Generic SK Key Parsing Helper functions
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 */
trait Common
{
    /**
     * Parses the SSH wire format of a security key public key
     *
     * $blob is everything after the key type, which has already been read. Per PROTOCOL.u2f the layouts are:
     *
     *   string "sk-ssh-ed25519@openssh.com"           string "sk-ecdsa-sha2-nistp256@openssh.com"
     *   string public key (32 bytes)                  string curve name ("nistp256")
     *   string application                            string Q (uncompressed point)
     *                                                 string application
     *
     * The whole blob must be consumed.
     */
    private static function parseBlob(string $type, string $blob): array
    {
        $components = self::parsePublicFields($type, $blob);
        if (strlen($blob)) {
            throw new UnexpectedValueException('Unexpected trailing data after the application (' . strlen($blob) . ' bytes)');
        }
        return $components;
    }

    /**
     * Reads the public fields (everything from the key type through to the application) off the front of $blob
     *
     * Any trailing data is left in $blob. Private keys have additional fields after the application.
     */
    private static function parsePublicFields(string $type, string &$blob): array
    {
        if (!array_key_exists($type, SK::TYPES)) {
            throw new UnexpectedValueException("Unsupported security key type ($type)");
        }

        $curveName = SK::TYPES[$type];
        if (!isset($curveName)) {
            [$point, $application] = Strings::unpackSSH2('ss', $blob);
            if (strlen($point) != 32) {
                throw new UnexpectedValueException('Length of ' . $type . ' public key should be 32 - not ' . strlen($point));
            }
            $inner = Strings::packSSH2('ss', 'ssh-ed25519', $point);
        } else {
            [$innerCurveName, $point, $application] = Strings::unpackSSH2('sss', $blob);
            if ($innerCurveName !== $curveName) {
                throw new UnexpectedValueException("Key type $type requires curve $curveName - not $innerCurveName");
            }
            // PROTOCOL.u2f encodes Q as an ec_point and RFC 5656 § 3.1 says point compression MAY be used, however,
            // phpseclib always saves points uncompressed so a compressed point wouldn't survive a round trip and the
            // fingerprint would change. OpenSSH doesn't accept compressed points either.
            $length = match ($curveName) {
                'nistp256' => 65,
                'nistp384' => 97,
            };
            if (strlen($point) != $length || $point[0] != "\4") {
                throw new UnexpectedValueException("$type public keys should be uncompressed points of length $length");
            }
            $inner = Strings::packSSH2('sss', 'ecdsa-sha2-' . $curveName, $curveName, $point);
        }

        // PROTOCOL.u2f describes the application as a URL-like string (typically "ssh:"). SSH strings (RFC 4251 § 5)
        // can contain NUL bytes but OpenSSH won't load keys whose application does, so such keys would be unusable
        if (str_contains($application, "\0")) {
            throw new UnexpectedValueException('The application contains a NUL byte');
        }

        // this validates that the point is on the curve
        $key = EC::loadPublicKeyFormat('OpenSSH', base64_encode($inner));
        if (!$key instanceof EC\PublicKey) {
            throw new UnexpectedValueException('Unable to load the embedded public key');
        }

        return [
            'type' => $type,
            'application' => $application,
            'key' => $key,
        ];
    }

    /**
     * Builds the SSH wire format of a security key public key
     */
    private static function buildBlob(string $type, EC\PublicKey $key, string $application): string
    {
        // the ordinary key is (string type, string pk) for Ed25519 or (string type, string curve, string Q) for ECDSA
        // and the security key is the same thing with a different type and the application tacked on at the end
        $inner = $key->toString('OpenSSH', ['binary' => true]);
        Strings::unpackSSH2('s', $inner);
        return Strings::packSSH2('s', $type) . $inner . Strings::packSSH2('s', $application);
    }
}
