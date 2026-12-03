# Traceroute



Программа для трассировки сетевого маршрута до указанного IP-адреса.

## Установка

```bash
chmod +x traceroute.py
sed -i 's/\r$//' traceroute.py
mkdir -p ~/.local/bin
ln -sf "$(pwd)/traceroute.py" ~/.local/bin/traceroute
echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.bashrc
source ~/.bashrc
sudo setcap cap_net_raw,cap_net_admin+eip "$(readlink -f "$(which python3)")"
````
После установки программу можно запускать из любой директории.

## Использование

Общий формат запуска:

```bash
traceroute [OPTIONS] IP_ADDRESS {tcp|udp|icmp}
```

### Примеры запуска



```bash
traceroute 8.8.8.8 icmp
traceroute 8.8.8.8 tcp
traceroute 8.8.8.8 udp
traceroute -v 8.8.8.8 icmp
traceroute -t 3 8.8.8.8 icmp
traceroute -p 443 8.8.8.8 tcp
traceroute -n 10 8.8.8.8 icmp
```