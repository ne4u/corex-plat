//! Fixed throw-away signing keys for unit tests (feature `test-util`).
//! Never used outside tests; the private halves are published in the repo.

pub const RSA_PRIVATE_PEM: &str = r#"-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCtVuZ2qCEpR2li
Im1qD3Z0HSx4ojOsWhYixZM0bdqQyq5ndGRwxOu7seZQ8cugC/NVVXDrzRv0ugDy
0AEfDDKRdK+QWI2cHCIy1nvZnxsVzTjdXHHnu3GuXpCcCjNinp1jJLllQgQ1BhaZ
F/K7FPkoD710YmdNMj7g8S+Xi08TzEnOFyc1RUqlHn2yfVX7mxNCsR9zPeyysvoW
ex5ktMlx7Yzk8/5IV/AUjEsmBEVkn/xcomknCce5ecHZ86/G2U6lduDTz+9PjMzz
yXkQ1hOwzJwp1pWwncsCvftLRNQriAphv0JvApZoteLiwZ95uuneNUm6/dkO863W
DXalXQ8fAgMBAAECggEABjfa1qDbZ66vIh0YDbj2R94QDVfMQL+OkbrCuBvEvnL2
5LExNTZrOnV8TKUP5/LlzMbe4SaffRz7EbrSf3mhisRD1ArJMbN0qpw1Hy5s+1A8
XPyG/Ygk4Nt1lpNrGnuUK81SdUZz/i70upM4Wuu6sGw4IKezCvrldI5SZb5SnOQk
/9gCgW+OoKecKh26RhC4Z2fLA2ZLFX8wNXxGUgQ4YbsFnJ+JPUab7RiTRnhwraRB
OCpfm75zHtCWccsRgdB3HTOxG0EpIJpK5ozZ6XiRqwYwOeFbXQps0FPZhqB3xZZy
wCbJIlnfvfTo4F+KGeRU73UcyXbE1ujoZuHhRODHiQKBgQDr1gx6ej97U6ZyeLVd
TPPKLeTCmio8Giq84Xe6otcFOeKgHo4PC7mq9qgfKyCl9ghxMHflwRgv8ClgC6F1
nEo7IDlqu1BMZEL0kJF4+K7HQ25NwkrXcPu/H2Gra1rg+IpDcfYOOC+8vgs4YU/Z
QWUyFwhpbCNv8C8jlg6Q+dHP+wKBgQC8KO6m6S9mG4rmxwXjJQRxrvcAfQgYSCRP
bV2SVJdFefxnwBED8kNTMhcXgPapjMMBfXE1F/jnP0YCYIEgQ2OHMp0kU0Ue+Gsc
WhlaHHTr/sB/Zb16sY4GzBhFlk4V0fJOjE+m3Dn1c7cY/35alwWYAVE4Aq27lbP0
cL9l3BqALQKBgGmkR5CxpDAtZ3kNo0h5CRe++SNHBbZIjm5vnT9oZGM968uIBGCv
AuuXc/YKTqSpEl0JthugJKKMtSwF6bySVxonNDEgWTbvDqMZA2EqHLi79vQ0HWxm
ew7BEvJDs8Dk9KKDsRHrj06/3qzRwn/ycE9AzA7VVwZ0k9kgBcRhc9/zAoGBAIWk
PP1oGjZX0axgJ5pRrHpiXyWFqL42XzPa5d8NHfRG1DOMg4leBNuOdEBJZOjABbGF
O2cOg8cbdcoyaQRVWNep51rpmeqJXupgRClwlMsZwfe6d34xpkLFq2ehfgyZdZS8
q8ZEHRZs/dtPfJszMNHp/ZnerS7TAWHYwtjCIEBxAoGBAJAeHdPZlsKzn5iwKGGo
By6xDkvYiJor1R/jI+0HZhK42Xlz1oz8KRdbTMGVMxyT5WnD/ys9yt7PafwX0GZg
8uVezGStu4CdLl0lwr+komAVoFIaSYZZdkxHDL1rN9pvXT7XFvBox8jmY6f8eRus
KBEggClIBu+BmSjSnh43699a
-----END PRIVATE KEY-----
"#;

/// Public half of `RSA_PRIVATE_PEM` (kid `rsa-1`).
pub const RSA_JWK: &str = r#"{"kty":"RSA","kid":"rsa-1","use":"sig","n":"rVbmdqghKUdpYiJtag92dB0seKIzrFoWIsWTNG3akMquZ3RkcMTru7HmUPHLoAvzVVVw680b9LoA8tABHwwykXSvkFiNnBwiMtZ72Z8bFc043Vxx57txrl6QnAozYp6dYyS5ZUIENQYWmRfyuxT5KA-9dGJnTTI-4PEvl4tPE8xJzhcnNUVKpR59sn1V-5sTQrEfcz3ssrL6FnseZLTJce2M5PP-SFfwFIxLJgRFZJ_8XKJpJwnHuXnB2fOvxtlOpXbg08_vT4zM88l5ENYTsMycKdaVsJ3LAr37S0TUK4gKYb9CbwKWaLXi4sGfebrp3jVJuv3ZDvOt1g12pV0PHw","e":"AQAB"}"#;

pub const P256_PRIVATE_PEM: &str = r#"-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg6MXqfMmRKDDwg0oz
rs7/qCCAhrSFhFnSsKEK4imuN2mhRANCAASm9T4Y9bsaXwY/JlrHZF5/Ku9gUFGP
Q1+P5kGH8Dhsp16IbJIIHLuY4xi8QiTDwrDPCkz3a4gIJ6jwODJZ4nFr
-----END PRIVATE KEY-----
"#;
pub const P256_JWK: &str = r#"{"kty":"EC","kid":"p256-1","crv":"P-256","x":"pvU-GPW7Gl8GPyZax2RefyrvYFBRj0Nfj-ZBh_A4bKc","y":"Xohskggcu5jjGLxCJMPCsM8KTPdriAgnqPA4MlnicWs"}"#;

pub const P384_PRIVATE_PEM: &str = r#"-----BEGIN PRIVATE KEY-----
MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDDRA5Q30AFjQzSsTkow
AodbfhPxjZQB6tiFdKUDFROOWE/xgTVuuGLMcubq2wJ3Q2WhZANiAAT3OPyBvMux
f7lNnYh83JoTMEoMldtyQa4MQ0+cw61KfVrm42Lh9r9iOivSDZRdTXNW2K+SmQSx
NTmUZMLcrODhKpixaCOBsqFovNvwJV2L/z1/XgAY29SuSmGzQuhnm50=
-----END PRIVATE KEY-----
"#;
pub const P384_JWK: &str = r#"{"kty":"EC","kid":"p384-1","crv":"P-384","x":"9zj8gbzLsX-5TZ2IfNyaEzBKDJXbckGuDENPnMOtSn1a5uNi4fa_Yjor0g2UXU1z","y":"VtivkpkEsTU5lGTC3Kzg4SqYsWgjgbKhaLzb8CVdi_89f14AGNvUrkphs0LoZ5ud"}"#;

pub const ED25519_PRIVATE_PEM: &str = r#"-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIF4VIPtRAmUtR6fi2vou3IwgYTXfeH0Rb4yiu7+yUitZ
-----END PRIVATE KEY-----
"#;
pub const ED25519_JWK: &str = r#"{"kty":"OKP","kid":"ed-1","crv":"Ed25519","x":"y2EkJJHMNS2wGJss8x7fzXBP1jtiOrlmkC0tfjffQLk"}"#;
