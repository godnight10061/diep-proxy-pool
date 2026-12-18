# diep-proxy-pool (Private)

Private Diep.io SOCKS5 proxy pool maintained automatically via GitHub Actions.

- \
iceData.txt\: Priority-0 proxies (\host:port:user:pass\ or \socks5://...\).
- \data.txt\: Priority-1 SOCKS5 proxy list (\socks5://ip:port\).
- \processed_proxies.json\: Auto-generated sorted list of live proxies that passed all 4 stages (\google.com/generate_204\ -> \diep.io\ -> \directory.diep.io/best-region\ -> \wss://\).
