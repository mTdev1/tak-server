#!/bin/bash
# Makes an ATAK / iTAK friendly data package containing CA, user cert, user key
if [ $# -eq 0 ]
  then
    echo "No arguments supplied. Need an IP and a user eg. ./certDP.sh 192.168.0.2 user1"
    exit
fi

IP=$1
USER=$2
UUID=$(uuidgen 2>/dev/null || cat /proc/sys/kernel/random/uuid)
: "${USERPASS:?USERPASS must be set (client .p12 password)}"

# Build a public-only truststore for the EUD with its own throwaway password.
# Never ship the server's truststore-root.p12: its password (ROOTCAPASS) also
# protects the root CA key and the signing keystore.
ROOT_CA=tak/certs/files/root-ca.pem
if [ ! -r "$ROOT_CA" ]; then
  echo "$ROOT_CA not found. Run setup first."
  exit 1
fi

# The package must carry the client cert, and USERPASS must open it. Otherwise the EUD
# connects without a client cert and TAK rejects it with "peer not verified".
CLIENT_P12=tak/certs/files/$USER.p12
if [ ! -r "$CLIENT_P12" ]; then
  echo "$CLIENT_P12 not found. Create the client cert first (see FAQ 'How do I make a new certificate for my EUDs?')."
  exit 1
fi
if ! openssl pkcs12 -in "$CLIENT_P12" -noout -passin pass:"$USERPASS" 2>/dev/null \
  && ! openssl pkcs12 -legacy -in "$CLIENT_P12" -noout -passin pass:"$USERPASS" 2>/dev/null; then
  echo "USERPASS does not open $CLIENT_P12. Use the password the cert was created with."
  exit 1
fi
TRUSTPASS=$(openssl rand -hex 16)
STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT
# -legacy keeps older Android devices happy (as makeRootCa.sh does); OpenSSL 1.x has no -legacy flag
openssl pkcs12 -legacy -export -nokeys -in "$ROOT_CA" -out "$STAGE/truststore-root.p12" -passout pass:$TRUSTPASS 2>/dev/null \
  || openssl pkcs12 -export -nokeys -in "$ROOT_CA" -out "$STAGE/truststore-root.p12" -passout pass:$TRUSTPASS \
  || { echo "Failed to build EUD truststore"; exit 1; }

# server.pref

echo "<?xml version='1.0' encoding='ASCII' standalone='yes'?>" > server.pref
echo "<preferences>" >> server.pref
echo "  <preference version=\"1\" name=\"cot_streams\">" >> server.pref
echo "    <entry key=\"count\" class=\"class java.lang.Integer\">1</entry>" >> server.pref
echo "    <entry key=\"description0\" class=\"class java.lang.String\">TAK Server</entry>" >> server.pref
echo "    <entry key=\"enabled0\" class=\"class java.lang.Boolean\">true</entry>" >> server.pref
echo "    <entry key=\"connectString0\" class=\"class java.lang.String\">$IP:8089:ssl</entry>" >> server.pref
echo "  </preference>" >> server.pref
echo "  <preference version=\"1\" name=\"com.atakmap.app_preferences\">" >> server.pref
echo "    <entry key=\"displayServerConnectionWidget\" class=\"class java.lang.Boolean\">true</entry>" >> server.pref
echo "    <entry key=\"caLocation\" class=\"class java.lang.String\">cert/truststore-root.p12</entry>" >> server.pref
echo "    <entry key=\"caPassword\" class=\"class java.lang.String\">$TRUSTPASS</entry>" >> server.pref
echo "    <entry key=\"clientPassword\" class=\"class java.lang.String\">$USERPASS</entry>" >> server.pref
echo "    <entry key=\"certificateLocation\" class=\"class java.lang.String\">cert/$USER.p12</entry>" >> server.pref
echo "  </preference>" >> server.pref
echo "</preferences>" >> server.pref


# manifest.xml

echo "<MissionPackageManifest version=\"2\">" > manifest.xml
echo "  <Configuration>" >> manifest.xml
echo "    <Parameter name=\"uid\" value=\"$UUID\"/>" >> manifest.xml
echo "    <Parameter name=\"name\" value=\"$USER DP\"/>" >> manifest.xml
echo "    <Parameter name=\"onReceiveDelete\" value=\"true\"/>" >> manifest.xml
echo "  </Configuration>" >> manifest.xml
echo "  <Contents>" >> manifest.xml
echo "    <Content ignore=\"false\" zipEntry=\"certs\\server.pref\"/>" >> manifest.xml
echo "    <Content ignore=\"false\" zipEntry=\"certs\\truststore-root.p12\"/>" >> manifest.xml
echo "    <Content ignore=\"false\" zipEntry=\"certs\\$USER.p12\"/>" >> manifest.xml
echo "  </Contents>" >> manifest.xml
echo "</MissionPackageManifest>" >> manifest.xml

zip -j tak/certs/files/$USER-$IP.dp.zip manifest.xml server.pref "$STAGE/truststore-root.p12" tak/certs/files/$USER.p12
echo "-------------------------------------------------------------"
echo "Created certificate data package for $USER @ $IP as tak/certs/files/$USER-$IP.dp.zip"
