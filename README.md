# Proxy

❤ **WORK WITH Gemini**

An HTTP proxy server, supports bridging from SOCKS5.

## Configuration

```jsonc
{
  "listen": ":8080",
  "proxy": {
    # Auth enable
    "auth": false,
    "username": "admin",
    "password": "password"
  },
  "socks": {
    # Bridge enable
    "enable": true,
    # Upstream auth enable
    "auth": true,
    "addr": "127.0.0.1:1080",
    "username": "socksuser",
    "password": "sockspass"
  }
}
```

## License

MIT
