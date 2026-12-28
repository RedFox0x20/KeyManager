/* Replaces the end of sk-dummy.c from OpenSSH: asks for the PIN 1234 like a real
 * security key, and holds one key that can be loaded. For tests only. */

static int
check_pin(uint8_t flags, const char *pin)
{
	if ((flags & SSH_SK_USER_VERIFICATION_REQD) == 0)
		return 0;
	return pin != NULL && strcmp(pin, "1234") == 0 ?
	    0 : SSH_SK_ERR_PIN_REQUIRED;
}

int
sk_enroll(uint32_t alg, const uint8_t *challenge, size_t challenge_len,
    const char *application, uint8_t flags, const char *pin,
    struct sk_option **options, struct sk_enroll_response **enroll_response)
{
	int r = check_pin(flags, pin);

	return r != 0 ? r : dummy_enroll(alg, challenge, challenge_len,
	    application, flags, pin, options, enroll_response);
}

int
sk_sign(uint32_t alg, const uint8_t *data, size_t datalen,
    const char *application, const uint8_t *key_handle, size_t key_handle_len,
    uint8_t flags, const char *pin, struct sk_option **options,
    struct sk_sign_response **sign_response)
{
	int r = check_pin(flags, pin);

	return r != 0 ? r : dummy_sign(alg, data, datalen, application,
	    key_handle, key_handle_len, flags, pin, options, sign_response);
}

/* The first test key of RFC 8032: 32 secret bytes, then the public key. */
static const uint8_t resident[64] = {
	0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60,
	0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
	0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19,
	0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
	0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7,
	0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
	0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25,
	0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
};

static uint8_t *
copy_of(const void *data, size_t len)
{
	uint8_t *copy = malloc(len);

	if (copy != NULL)
		memcpy(copy, data, len);
	return copy;
}

int
sk_load_resident_keys(const char *pin, struct sk_option **options,
    struct sk_resident_key ***rks, size_t *nrks)
{
	struct sk_resident_key *key = calloc(1, sizeof(*key));
	struct sk_resident_key **list = calloc(1, sizeof(*list));

	(void)options;
	if (check_pin(SSH_SK_USER_VERIFICATION_REQD, pin) != 0)
		return SSH_SK_ERR_PIN_REQUIRED;
	if (key == NULL || list == NULL)
		return SSH_SK_ERR_GENERAL;
	key->alg = SSH_SK_ED25519;
	key->application = strdup("ssh:test");
	key->flags = SSH_SK_USER_PRESENCE_REQD;
	key->user_id = copy_of("me", 2);
	key->user_id_len = 2;
	key->key.public_key = copy_of(resident + 32, 32);
	key->key.public_key_len = 32;
	key->key.key_handle = copy_of(resident, sizeof(resident));
	key->key.key_handle_len = sizeof(resident);
	list[0] = key;
	*rks = list;
	*nrks = 1;
	return 0;
}
