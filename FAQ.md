# FREQUENTLY ASKED QUESTIONS

## docker-compose not found?
If you have definitely installed Docker, try "docker compose" (with a space). This pointless modification broke scripts around the world but it's only Docker right!
We have fixed this in the latest script to handle both.

## Where are the docs?

You can find the PDF manual in the tak/docs folder and get help from *community volunteers* via the TAK Discord server. If you ask a bone FAQ already covered in the manual, or demand urgent assistance, expect to get some grief. **RTFM and be patient**.

## How do I start over?
```
sudo ./scripts/cleanup.sh
```

This script will stop the TAK Server container, remove the mapped database volume and remove the folder "tak" which is created in the project root directory (cloned from github) during the setup process. 

WARNING: If you have data in an existing TAK database container it will be lost.

## How do I make a new certificate for my EUDs?

Create the client cert, then package it. `CAPASS` is the CA password (`truststorePass` in `tak/CoreConfig.xml`); `PASS` becomes the `.p12` password the EUD needs:

```bash
docker compose exec tak bash -c "cd /opt/tak/certs && CAPASS='<ROOTCAPASS>' PASS='<USERPASS>' ./makeCert.sh client EUD2"
docker compose exec tak bash -c "chown -R $(id -u):$(id -g) /opt/tak/certs/"
USERPASS='<USERPASS>' ./scripts/certDP.sh <server IP> EUD2
```

This writes `EUD2.p12` and the data package `EUD2-<server IP>.dp.zip` to `./tak/certs/files/`. Import the `.dp.zip` on the device. `certDP.sh` refuses to build a package if the `.p12` is missing or `USERPASS` doesn't open it, because such a package makes the EUD connect without a client cert, which TAK rejects with "peer not verified".

## Why does my EUD not connect?
Ensure you have created EUD certificates and have configured the following properly on your ATAK server settings:
    
- Address: Can you reach this with a browser on Android? If not - fix your network.
- Protocol: SSL
- Server Port: 8089
- Uncheck "Use default SSL/TLS Certificates"
- Import truststore-root.p12 from your data package (`./scripts/certDP.sh`) to "Import Trust Store" with the `caPassword` from its `server.pref`. Do not use the server's own `tak/certs/files/truststore-root.p12`: its password also protects the CA keys
- Import {user}.p12 to "Import Client Certificate" with the name you chose during setup and the same password

On the server check:

- You have added a user eg. EUD1 https://takserver:8443/user-management/index.html#!/
- You have created a certificate for this user with the same name/callsign so EUD1 needs a matching file within ./tak/certs/files called EUD1.p12

## WinTAK or a script is rejected with "peer not verified" or `alert 80 internal_error`?

Setup creates the certificates in this order, so they are not all signed by the same CA:

```
SPVTAKServer (root)
├── <server IP>, admin       signed before the intermediate exists
└── SPVintermediate
    └── EUD1, later ./makeCert.sh client certs, enrolled certs
```

The server must be able to link a client cert to something in its truststore (`truststore-root.jks`). ATAK and iTAK send their cert together with `SPVintermediate`. WinTAK (Windows TLS) and tools such as `curl --cert`, Python `ssl`, Node-RED and hardware gateways send only their own cert. If the truststore holds only the root, those clients are rejected: TAK logs `Certificate error: peer not verified` and the client sees `alert 80 internal_error`.

`scripts/setup.sh` therefore adds `SPVintermediate` to `truststore-root.jks`. Servers set up before that change need it once, run on the host from the repo folder (`<tak container>` is the NAME from `docker ps`):

```bash
PASS=$(sed -n 's/.*truststoreFile="[^"]*truststore-root.jks" truststorePass="\([^"]*\)".*/\1/p' tak/CoreConfig.xml | head -n 1)
cp tak/certs/files/truststore-root.jks tak/certs/files/truststore-root.jks.bak
docker exec <tak container> keytool -importcert -noprompt -alias spvintermediate \
  -file /opt/tak/certs/files/SPVintermediate.pem \
  -keystore /opt/tak/certs/files/truststore-root.jks -storepass "$PASS"
docker restart <tak container>
```

Check it with `keytool -list` on the same keystore: both the root and `spvintermediate` must be listed.

To check a connection by hand:

```bash
openssl s_client -connect <server-ip>:8089 -cert client.pem -key client.key -CAfile root-ca.pem
```

Possible future cleanup (not done): create the intermediate right after the root in `scripts/setup.sh` so every cert is signed by it. That needs a fresh setup and new certs on every device.

## How do I enable Certificate Enrollment?

Visit https://localhost:8443/Marti/security/index.html#!/modifySecConfig and click Edit.
Enable "Enable Certificate Enrollment" and then Submit.

## I can't import the certificate to my browser?
Ensure the admin.p12 file is owned by you. Use the [[password]] password when prompted and ensure you enable the TAK authority to "authenticate websites" in Firefox.

## Edit the HTML
WARNING: You may break your server. Use at your own risk:
![meh](img/allyourtak.png "All your tak")

The following command, run from inside the TAK container will extract HTML to a folder structure so you can edit it. Once done, copy back the modified file(s).

    jar -xvf /opt/tak/takserver.war
    (edit .html pages in Marti/...)
    jar -uvf /opt/tak/takserver.war Marti/menubar.html

Once copied over, reload your interface and enjoy :)

## How can I upload a data package to Marti sync?
This is uber-secret.
A successful POST will return a JSON message containing a SHA256 hash. This hash is the unique filename on the server

## Why was the license changed

The GPL3.0 license was replaced with the more permissive MIT license in July 2025 since we learnt lawyers were making an unreasonable amount of amendments to Tak Server's GPL3.0 section 7 (Additional Terms) to further complicate the already complex licensing situtation. 

We replaced the complex GPL3.0 license with a simple one which doesn't obligate users to do anything (or require input from a lawyer).


### Upload

    curl 'https://127.0.0.1:8443/Marti/sync/upload' \
    --cert ssl/user.pem:[[password]] \
    --key ssl/user.key \
    --cacert ssl/ca.pem \
    -F assetfile=@BIGPLAN.MK2.zip \
    -F Name=BIGPLAN.MK2 \
    -k -v

### Download

    https://takserver:8443/Marti/sync/content?hash=a10f4b65b27fd9ce047bf7c94f5841a503d1910d76cd156f749c4ff69e90ac33

## How do I renabled TCP on port 8087

Edit docker-compose.yml and add port mappings for "8087:8087" around line 28.
Rebuild.

    docker-compose build

## Clients on the VPN can't connect (TLS fails, plain HTTP works)?

Use the diagnostic listener in `docker/http-test` to see which traffic gets through the VPN (e.g. FortiClient). It takes over the TAK ports with the real TAK certificates and logs every connection, and a sidecar records the packets on the host.

On the TAK host (TAK is stopped while it runs):

```
./scripts/capture.sh start --stop-tak
```

On a laptop connected to the VPN, with `root-ca.pem` and `EUD1.p12` copied from `tak/certs/files/`:

```
python3 docker/http-test/probe.py --host <TAK host IP> --ca root-ca.pem \
  --p12 EUD1.p12 --p12-pass '<USERPASS>' --json vpn.json --report vpn-report.md
```

Run it again with the VPN disconnected (or from the LAN) to get a baseline. Then, back on the host:

```
./scripts/capture.sh summary   # per-connection verdicts from the pcap
./scripts/capture.sh stop      # then: docker compose start tak
```

Each port is probed with: TCP, raw bytes, plain HTTP, TLS 1.3 and TLS 1.2 with a self-signed cert, TLS with the TAK cert chain (TLS 1.2, as TAK uses), verified against the TAK CA, and with the client certificate. A payload sweep follows, then a path MTU check and a TLS check of a public site. Typical results:

- **Plain works, TLS times out, large plain downloads also time out**: the VPN loses packets bigger than its MTU. The pcap shows the server retransmitting large segments that are never acknowledged. Ask for TCP MSS clamping on the tunnel.
- **TLS is reset within milliseconds**: an IPS or deep-inspection policy. If the pcap's RST has a different TTL than the client's other packets, a middlebox injected it.
- **TLS 1.3 works but TLS 1.2 fails**: in TLS 1.2 the certificate is visible on the wire and a certificate-inspection policy is rejecting the self-signed/private CA.
- **The received certificate is issued by something other than the TAK CA (e.g. Fortinet)**: SSL deep inspection replaces certificates; mTLS to TAK cannot work through it until the TAK host is exempted.

`vpn-report.md` lists the evidence and what to ask the VPN administrator for. `--real-tak` runs the TLS steps against the normal TAK server instead of the diag listener. Output is written to `./diag/`.

# Known issues

  ## Loads of repeat java exceptions eg java.lang.RuntimeException...
One or two is expected behaviour due to the time the backend processes take to start up. If you get lots or it's still ongoing after 2 minutes, run the cleanup script as sudo to prune stale images.

  ## Failed to initialize pool: Connection to tak-database:5432 refused
This indicates a docker network issue. Run the clean up script as sudo to prune stale networks.

 ## The login screen doesn't take my password?
 Just wait a minute or two. This is expected behaviour due to the time the backend processes take to start up.

 ## Running the /setup wizard breaks the database?
 This script **is the wizard** so it gets you past the setup wizard (Section 4.4 in the configuration guide) and populates the database tables. Only run the wizard if you know what you're doing as **this will break your database connection** - at which point you should set this up the hard way.

## ERROR: could not find an available, non-overlapping IPv4 address pool among the defaults to assign to the network
Stop your vpn, prune your networks
```
service openvpn stop
docker network prune
```
## My custom logo doesn't show up?
If the script ran as sudo and completed ok, refresh your browser's cache with Ctrl-F5