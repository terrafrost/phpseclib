<?php

/**
 * PuTTY / RFC 4716 Formatted SK Key Handler
 *
 * PHP version 8.1+
 *
 * Public keys are saved in the RFC 4716 format. PuTTY private keys (PPK) are not supported.
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\Crypt\SK\Formats\Keys;

use phpseclib4\Common\Functions\Strings;
use phpseclib4\Crypt\Common\Formats\Keys\PuTTY as Progenitor;
use phpseclib4\Crypt\EC;
use phpseclib4\Exception\UnsupportedValueException;

/**
 * PuTTY / RFC 4716 Formatted SK Key Handler
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 */
abstract class PuTTY extends Progenitor
{
    use Common;

    /**
     * Public Handler
     *
     * @var string
     */
    public const PUBLIC_HANDLER = OpenSSH::class;

    /**
     * Supported Key Types
     */
    protected static array $types = [
        'sk-ssh-ed25519@openssh.com',
        'sk-ecdsa-sha2-nistp256@openssh.com',
        'sk-ecdsa-sha2-nistp384@openssh.com',
    ];

    /**
     * Break a public key down into its constituent components
     */
    public static function load(
        #[\SensitiveParameter] string $key,
        #[\SensitiveParameter] ?string $password
    ): array {
        $components = parent::load($key, $password);
        if (isset($components['private'])) {
            throw new UnsupportedValueException('Security key private keys are not currently supported');
        }

        return $components;
    }

    /**
     * Convert a security key public key to the RFC 4716 format
     */
    public static function savePublicKey(string $type, EC\PublicKey $key, string $application, array $options = []): string
    {
        $blob = self::buildBlob($type, $key, $application);
        // wrapPublicKey() prepends the type
        Strings::unpackSSH2('s', $blob);

        return self::wrapPublicKey($blob, $type);
    }
}
