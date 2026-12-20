<?php

/**
 * OpenSSH security key (FIDO / U2F) public keys
 *
 * PHP version 8.1+
 *
 * Supports the following key types:
 *
 * - sk-ssh-ed25519@openssh.com
 * - sk-ecdsa-sha2-nistp256@openssh.com
 * - sk-ecdsa-sha2-nistp384@openssh.com
 *
 * Here's an example of how to use it:
 * <code>
 * <?php
 * include 'vendor/autoload.php';
 *
 * $key = \phpseclib4\Crypt\PublicKeyLoader::loadPublicKey(file_get_contents('id_ed25519_sk.pub'));
 * if ($key instanceof \phpseclib4\Crypt\SK\PublicKey) {
 *     echo $key->getKeyType() . "\n";
 *     echo $key->getApplication() . "\n";
 *     echo $key->getFingerprint('sha256') . "\n";
 *     echo $key->toString('OpenSSH') . "\n";
 * }
 * ?>
 * </code>
 *
 * Security key public keys wrap an ordinary Ed25519 or ECDSA public key but are not interchangeable with them: the key
 * type and application are part of the key (and of its fingerprint) and signatures are made over different data.
 * Formats that can only hold the embedded key (eg. PKCS8) are therefore not supported. If you really do want the
 * embedded key, use getEmbeddedKey().
 *
 * Private keys can be loaded and saved but can't sign: the actual private key never leaves the authenticator. The
 * private key file only holds some flags and a key handle that the authenticator uses to identify the key.
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 * @link      https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.u2f
 */

declare(strict_types=1);

namespace phpseclib4\Crypt;

use phpseclib4\Crypt\Common\AsymmetricKey;
use phpseclib4\Crypt\SK\{PrivateKey, PublicKey};

/**
 * OpenSSH security key (FIDO / U2F) public keys
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 */
abstract class SK extends AsymmetricKey
{
    /**
     * Algorithm Name
     *
     * @var string
     */
    public const ALGORITHM = 'SK';

    /**
     * Supported key types and the curve name embedded in the key blob (null for Ed25519)
     */
    public const TYPES = [
        'sk-ssh-ed25519@openssh.com' => null,
        'sk-ecdsa-sha2-nistp256@openssh.com' => 'nistp256',
        'sk-ecdsa-sha2-nistp384@openssh.com' => 'nistp384',
    ];

    /**
     * SSH key type (eg. sk-ssh-ed25519@openssh.com)
     */
    protected string $type;

    /**
     * Application (eg. ssh:)
     */
    protected string $application;

    /**
     * Embedded Ed25519 / ECDSA public key
     */
    protected EC\PublicKey $key;

    /**
     * OnLoad Handler
     */
    protected static function onLoad(array $components): static
    {
        if (isset($components['keyHandle'])) {
            $new = new PrivateKey();
            $new->flags = $components['flags'];
            $new->keyHandle = $components['keyHandle'];
            $new->reserved = $components['reserved'];
        } else {
            $new = new PublicKey();
        }
        $new->type = $components['type'];
        $new->application = $components['application'];
        $new->key = $components['key'];

        return $new; // @phpstan-ignore return.type (PublicKey and PrivateKey are the only concrete children of SK.)
    }

    /**
     * Returns the SSH key type (eg. sk-ssh-ed25519@openssh.com)
     */
    public function getKeyType(): string
    {
        return $this->type;
    }

    /**
     * Returns the application (eg. ssh:)
     */
    public function getApplication(): string
    {
        return $this->application;
    }

    /**
     * Returns the embedded Ed25519 / ECDSA public key
     *
     * The returned key does not know about the key type or the application. Its fingerprint will differ from that of
     * the security key and it can NOT be used to verify signatures made by the security key, since those signatures
     * are not made over the message directly. See PROTOCOL.u2f.
     */
    public function getEmbeddedKey(): EC\PublicKey
    {
        return $this->key;
    }

    /**
     * Returns the curve of the embedded key
     */
    public function getCurve(): string|array
    {
        return $this->key->getCurve();
    }

    /**
     * __toString() magic method
     *
     * PKCS8 (the default for other key types) can't hold security keys so OpenSSH is used instead
     */
    public function __toString(): string
    {
        return $this->toString('OpenSSH');
    }
}
