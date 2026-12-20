<?php

/**
 * OpenSSH Formatted SK Key Handler
 *
 * PHP version 8.1+
 *
 * Place in $HOME/.ssh/authorized_keys
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 * @link      https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.u2f
 * @link      https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.key
 */

declare(strict_types=1);

namespace phpseclib4\Crypt\SK\Formats\Keys;

use phpseclib4\Common\Functions\Strings;
use phpseclib4\Crypt\Common\Formats\Keys\OpenSSH as Progenitor;
use phpseclib4\Crypt\EC;
use phpseclib4\Exception\UnexpectedValueException;

/**
 * OpenSSH Formatted SK Key Handler
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 */
abstract class OpenSSH extends Progenitor
{
    use Common;

    /**
     * Supported Key Types
     */
    protected static array $types = [
        'sk-ssh-ed25519@openssh.com',
        'sk-ecdsa-sha2-nistp256@openssh.com',
        'sk-ecdsa-sha2-nistp384@openssh.com',
    ];

    /**
     * Break a public or private key down into its constituent components
     *
     * Security key private keys don't contain any secret key material - that stays on the authenticator. Instead
     * they contain some flags and a key handle that the authenticator uses to identify the key.
     */
    public static function load(
        #[\SensitiveParameter] string $key,
        #[\SensitiveParameter] ?string $password = null
    ): array {
        $parsed = parent::load($key, $password);

        if (!isset($parsed['paddedKey'])) {
            return self::parseBlob($parsed['type'], $parsed['publicKey']) + ['comment' => $parsed['comment']];
        }

        $public = self::parseBlob($parsed['type'], $parsed['publicKey']);

        $paddedKey = $parsed['paddedKey'];
        [$type] = Strings::unpackSSH2('s', $paddedKey);
        if ($type != $parsed['type']) {
            throw new UnexpectedValueException("The public and private keys are not of the same type ($type vs $parsed[type])");
        }
        $components = self::parsePublicFields($type, $paddedKey);
        if (self::buildBlob($type, $components['key'], $components['application']) !== self::buildBlob($type, $public['key'], $public['application'])) {
            throw new UnexpectedValueException('The public key in the private section does not match the public key');
        }

        // per PROTOCOL.u2f the public fields are followed by the flags, the key handle and a reserved field. per
        // PROTOCOL.key the comment comes after that
        [$flags, $keyHandle, $reserved, $comment] = Strings::unpackSSH2('Csss', $paddedKey);

        // per PROTOCOL.key, the remaining bytes are padding and should be 1, 2, 3, etc.
        for ($i = 0; $i < strlen($paddedKey); $i++) {
            if (ord($paddedKey[$i]) != $i + 1) {
                throw new UnexpectedValueException('Invalid padding after the private key');
            }
        }

        return $components + [
            'flags' => $flags,
            'keyHandle' => $keyHandle,
            'reserved' => $reserved,
            'comment' => $comment,
        ];
    }

    /**
     * Convert a security key public key to the appropriate format
     */
    public static function savePublicKey(string $type, EC\PublicKey $key, string $application, array $options = []): string
    {
        $blob = self::buildBlob($type, $key, $application);

        if ($options['binary'] ?? self::$binary) {
            return $blob;
        }

        $comment = $options['comment'] ?? self::$comment;

        return $type . ' ' . base64_encode($blob) . ' ' . $comment;
    }

    /**
     * Convert a security key private key to the appropriate format
     */
    public static function savePrivateKey(
        string $type,
        EC\PublicKey $key,
        string $application,
        int $flags,
        #[\SensitiveParameter] string $keyHandle,
        string $reserved,
        #[\SensitiveParameter] ?string $password = null,
        array $options = []
    ): string {
        $publicKey = self::buildBlob($type, $key, $application);
        $privateKey = $publicKey . Strings::packSSH2('Css', $flags, $keyHandle, $reserved);

        return self::wrapPrivateKey($publicKey, $privateKey, $password, $options);
    }
}
