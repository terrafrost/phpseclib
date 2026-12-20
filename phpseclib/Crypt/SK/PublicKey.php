<?php

/**
 * OpenSSH security key (FIDO / U2F) public key
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib4\Crypt\SK;

use phpseclib4\Crypt\{Common, SK};
use phpseclib4\Exception\{BadMethodCallException, UnsupportedValueException};

/**
 * OpenSSH security key (FIDO / U2F) public key
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 */
final class PublicKey extends SK implements Common\PublicKey
{
    use Common\Traits\Fingerprint;

    /**
     * Verify a signature
     *
     * Security key signatures are made over SHA256(application) || flags || counter || SHA256(message), not over the
     * message itself, and aren't supported yet.
     */
    public function verify(string $message, string|array $signature): bool
    {
        throw new BadMethodCallException('Verification of security key signatures is not currently supported');
    }

    /**
     * Returns the public key
     *
     * Only formats that can hold the key type and the application (OpenSSH and PuTTY / RFC 4716) are supported
     */
    public function toString(string $type = 'OpenSSH', array $options = []): string
    {
        try {
            $format = self::validatePlugin('Keys', $type, 'savePublicKey');
        } catch (UnsupportedValueException $e) {
            throw new UnsupportedValueException(
                "$type can't represent security keys without losing the key type and application. " .
                "If you only want the embedded key use getEmbeddedKey()->toString('$type')",
                0,
                $e
            );
        }

        return $format::savePublicKey($this->type, $this->key, $this->application, $options);
    }
}
