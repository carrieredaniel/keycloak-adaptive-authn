## Parameter block

KC_CONTAINER=keycloak                     # container name on the server
REALM='<target-realm>'
API_CLIENT='kcadm-api'
API_CLIENT_SECRET='<kcadm-api-secret>'
TOP='Adaptive Browser Authorisation'
OTP_ROLE='RequireOTP'                     # realm-role; empty = rol-OTP-tak overslaan

TS_SITE='0x4AAAAAAE...'        # TURNSTILE_SITE_KEY
TS_SECRET='0x4AAAAAAE...'      # TURNSTILE_SECRET_KEY
TS_HOST='auth.example.com'     # TURNSTILE_EXPECTED_HOSTNAME (domain dependent!)
TS_ACTION='LOGIN'              # TURNSTILE_EXPECTED_ACTION


# Turnstile — real values, domein bound per environment:

kc(){ docker exec -i "$KC_CONTAINER" /opt/keycloak/bin/kcadm.sh "$@"; }
u(){ jq -rn --arg s "$1" '$s|@uri'; }

setp(){  # id requirement priority parent-alias   (parent = flow where the step DIRECT is located)
  jq -cn --arg id "$1" --arg r "$2" --argjson p "$3" '{id:$id,requirement:$r,priority:$p}' \
    | kc update "authentication/flows/$(u "$4")/executions" -r "$REALM" -f -; }
addexec(){ kc create "authentication/flows/$(u "$1")/executions/execution" -r "$REALM" -s provider="$2" -i; }
addsub(){  # parent-alias subflow-alias -> print real execution-id (seached, not via -i)
  kc create "authentication/flows/$(u "$1")/executions/flow" -r "$REALM" -s alias="$2" -s type=basic-flow >/dev/null
  kc get "authentication/flows/$(u "$1")/executions" -r "$REALM" \
    | jq -r --arg d "$2" '.[]|select(.displayName==$d and .level==0)|.id'|head -1; }
addcfg(){ kc create "authentication/executions/$1/config" -r "$REALM" -f -; }


## Pre-conditions on the target (before starting)
# The extension-JARs (keycloak-adaptive-authn + keycloak-adaptive-ext-ip-api) are in providers/,
# server has been build and restarted.
# The realm-niveau risk-engine config is enabled (algoritme/trust/fallback) — this is not part of the flow.
# If you're using OTP_ROLE: create this realm-rol manually via the GUI, the exact name  (without spaces!).
# kc get roles -r "$REALM" --fields name.
#
# Create a client kcadm-api with:
# - CLIENT AUTHORISATION: ON
# - SERVICE ACCOUNT ROLES: ON (rest => OFF)
# - Service account roles: view-realm, manage-realm, view-clients, manage-clients, view-events
#
# DISABLE the client after use

## Phase 0 — Authorisation

docker exec -it keycloak /opt/keycloak/bin/kcadm.sh \
    config credentials --server http://localhost:8080 \
  --realm $REALM --client $API_CLIENT --secret $API_CLIENT_SECRET


## Phase 1 — top-flow + top-level steps

kc create authentication/flows -r "$REALM" -s alias="$TOP" -s providerId=basic-flow -s topLevel=true -s builtIn=false

LM='Login Methods'
ID=$(addsub "$TOP" "$LM");  setp "$ID" REQUIRED 10 "$TOP"

ID=$(addexec "$LM" auth-cookie);                          setp "$ID" ALTERNATIVE 10 "$LM"
ID=$(addexec "$LM" identity-provider-redirector);         setp "$ID" ALTERNATIVE 20 "$LM"
ID=$(addexec "$LM" webauthn-authenticator-passwordless);  setp "$ID" ALTERNATIVE 30 "$LM"

AL='Adaptive Login'
ID=$(addsub "$LM" "$AL");                                 setp "$ID" ALTERNATIVE 40 "$LM"


## Phase 2 — Adaptive Login: risk + password, then the subflows

ID=$(addexec "$AL" default-risk-evaluator);   setp "$ID" REQUIRED 10 "$AL"
echo '{"alias":"before-user","config":{"requiresUserConfig":"false"}}' | addcfg "$ID"

ID=$(addexec "$AL" auth-username-password-form); setp "$ID" REQUIRED 20 "$AL"

ID=$(addexec "$AL" default-risk-evaluator);   setp "$ID" REQUIRED 30 "$AL"
echo '{"alias":"after-user","config":{"requiresUserConfig":"true"}}' | addcfg "$ID"


## Phase 3 — Require OTP by role (skip when OTP_ROLE is empty)
ID=$(addsub "$AL" "$OTP_ROLE");  setp "$ID" CONDITIONAL 40 "$AL"

ID=$(addexec "$OTP_ROLE" conditional-user-role);  setp "$ID" REQUIRED 10 "$OTP_ROLE"
jq -cn --arg r "$OTP_ROLE" '{alias:"Require OTP role condition",config:{condUserRole:$r,negate:"false"}}' | addcfg "$ID"

ID=$(addexec "$OTP_ROLE" auth-otp-form);          setp "$ID" REQUIRED 20 "$OTP_ROLE"


## Phase 4 — Medium - Turnstile

MED='Medium - Turnstile'
ID=$(addsub "$AL" "$MED");  setp "$ID" CONDITIONAL 50 "$AL"

ID=$(addexec "$MED" simple-risk-levels-condition);  setp "$ID" REQUIRED 10 "$MED"
echo '{"alias":"Medium risk level","config":{"level-config":"MEDIUM"}}' | addcfg "$ID"

ID=$(addexec "$MED" cloudflare-turnstile);          setp "$ID" REQUIRED 20 "$MED"
jq -cn --arg s "$TS_SITE" --arg k "$TS_SECRET" --arg h "$TS_HOST" --arg a "$TS_ACTION" \
  '{alias:"Turnstile Medium",config:{"site.key":$s,"secret.key":$k,"expected.hostname":$h,"expected.action":$a}}' | addcfg "$ID"


## Phase 5 — High - Verification + Registered strong factor

HIGH='High - Verification'
ID=$(addsub "$AL" "$HIGH");  setp "$ID" CONDITIONAL 60 "$AL"

ID=$(addexec "$HIGH" simple-risk-levels-condition);  setp "$ID" REQUIRED 10 "$HIGH"
echo '{"alias":"High risk level","config":{"level-config":"HIGH"}}' | addcfg "$ID"

ID=$(addexec "$HIGH" cloudflare-turnstile);          setp "$ID" REQUIRED 20 "$HIGH"
jq -cn --arg s "$TS_SITE" --arg k "$TS_SECRET" --arg h "$TS_HOST" --arg a "$TS_ACTION" \
  '{alias:"Turnstile High",config:{"site.key":$s,"secret.key":$k,"expected.hostname":$h,"expected.action":$a}}' | addcfg "$ID"

RSF='Registered strong factor'
ID=$(addsub "$HIGH" "$RSF");  setp "$ID" CONDITIONAL 30 "$HIGH"

ID=$(addexec "$RSF" conditional-user-configured);   setp "$ID" REQUIRED    10 "$RSF"
ID=$(addexec "$RSF" auth-otp-form);                 setp "$ID" ALTERNATIVE 20 "$RSF"
ID=$(addexec "$RSF" webauthn-authenticator);        setp "$ID" ALTERNATIVE 30 "$RSF"
ID=$(addexec "$RSF" auth-recovery-authn-code-form); setp "$ID" ALTERNATIVE 40 "$RSF"


## Phase 6 — verification

kc get "authentication/flows/$(u "$TOP")/executions" -r "$REALM" \
  --fields level,index,priority,requirement,displayName

