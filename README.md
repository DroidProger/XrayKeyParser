# XrayKeyParser

Keys parser for xray core.
Supports shadowsocks(outline), vmess, trojan and vless keys wiht tls, reality, tcp, websocket, grpc stream types

### since version 1.1 names of some parameters in config.json have been changed

#### Key must look like  
```
ss://...........# (ss://........? outline format)
or
vless://..........#
or
vmess://........
or
trojan://.......#
```

### Always backup your worked xray config.json 

This app is extract xray keys from web pages and telegramm channels
To run it type in terminal "path_to_app" "path_to_config_file"
Example for linux
```
/bin/xrkeyparser-nix64 /etc/xrkeyparser/config.json
```
### Parameters explanation
```
"xrconfigfile":"/etc/xray/config.json",
```
Path to xray-core config file
```
"xrpath":"/bin/systemctl",
"xrrestartcommand":[
  "restart",
  "xray.service"
],
```
Block of parameters for restarting xray-core. If xray-core is not running as a service, this section may look like this.
```
"xrpath":"/bin/xray",
    "xrrestartcommand":[
        "run",
        "-c",
        "/etc/xray/config.json"
    ],
```

If xray-core is running as a service, this section may look like this.
```
"xrpath":"/bin/systemctl",
    "xrrestartcommand":[
        "restart",
        "xray.service"
    ],
```

```
"outputfile":"/etc/xrkeyparser/parsingresult.json",
```
Results of parsing is save to this file.

```
"configsectionpath":[
        "outbounds"
    ],
```
Section path for outbound connections in xray config file, where servers will be added.

```
"serverseditpos":1,
```
Position from which outbound connections will be edited.

```
"tag":"out"
```
Tag for outbounds connection
```
"pingtimeout":int
```
Timeout for ping in seconds. Default is 2 sec, if it not set.
```
"links":[
        {
            "url":"https://t.me/some_channel_with_keys",
            "mask":[
                "ss://"
            ],
            "configcount":3,
            "parsetoptobot":false 
        },
        {
            "url":"https://www.some_site_with_keys.com/",
            "mask":[
                "ss://"
            ],
            "configcount":1,
            "parsetoptobot":true 
        },
        { 
            "url":"https://some_site.com/subscriptions/country/all/?key=7E8E45DD05FDD2E",
            "isSubscription":true,
            "mask":[
                "vless://"
            ],
            "configcount":2,
            "parsetoptobot":true
        },
        {
            "url":"/some/local/file.txt", (or C:\path\to\file.txt for windows)
            "mask":[
                "vless://",
                "vmess://"
            ],
            "configcount":3,
            "parsetoptobot":true 
        }
    ]
```
Links for parsing. In this section 

```
  "configcount" 
```
how many configs do you want to extract from this page
```
  "parsetoptobot"
```
if true parsing will done from top to bottom. 
- Use "true" for pages where new information placing at the top, like sites
- Use "false" for pages where new information placing at the
```
  "isSubscription"
```
set it to "true" if link is for base64 subscription format, otherwise set it to "false" or do not use
#### WARNING Keys must be separate by # in local file 

The following block of parameters is used to filter ip addresses by country. Because some genius makes servers(for example shadowsocks) in country with powerfull censorship, like Russia. You can exclude this ip from use if it belongs to a specific country.

```
"ipcheckserver"
```
Url to check if parsed IP address belongs to a country you don't want(or want) to connect to.

```
"ipcheckkey"
```
Key in json response
```
"ipcheckblacklist"
```
Mode for ipchecker - if "true" it blocks ip addresses when they match, if "false" it add only ip of given country
```
"ipcheckvalue"
```
Array of values in json response

It may look like
```
 "ipcheckserver":"https://ipinfo.io/",
 "ipcheckkey":"country",
 "ipcheckblacklist":true,
 "ipcheckvalue":[
    "RU",
    "CN"
  ]
```
or
```
 "ipcheckserver":"api.2ip.io/",
 "ipcheckkey":"country",
 "ipcheckblacklist":true,
 "ipcheckvalue":[
    "Russian Federation",
    "China"
  ]
```
or whitelist mode
```
 "ipcheckserver":"https://ipinfo.io/",
 "ipcheckkey":"country",
 "ipcheckblacklist":false,
 "ipcheckvalue":[
    "NL",
    "FR"
  ]
```
--------
I found a few servers wich can get simple request and send json response. To check it i used curl
```
curl https://ipinfo.io/1.2.3.4
curl api.2ip.io/1.2.3.4
curl https://geo.kamero.ai/api/geo?1.2.3.4
```


In output you can see how it returns country. For example
```
curl api.2ip.io/1.2.3.4
{
    "ip": "1.2.3.4",
    "city": "Moscow",
    "region": "Moscow",
    "country": "Russian Federation",
    "code": "RU",
    "emoji": ""
    "lat": "",
    "lon": "",
    "timezone": "Europe/Moscow",
    "asn": {
        "id": "",
        "name": "",
        "hosting": false
    },
    "signup": "Get more at 2ip.io/free"
}
```
If you know another servers like those let me know
