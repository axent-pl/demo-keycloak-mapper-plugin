from flask import Flask, request, render_template_string
import base64
import zlib
import base64
import uuid
import zlib
import datetime
import urllib.parse
import xml.etree.ElementTree as ET



def generate_saml_authn_request(issuer, destination, acs_url):
    issue_instant = datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    request_id = '_' + str(uuid.uuid4())
    
    saml_request = f"""<samlp:AuthnRequest
    xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
    ID="{request_id}"
    Version="2.0"
    IssueInstant="{issue_instant}"
    Destination="{destination}"
    AssertionConsumerServiceURL="{acs_url}"
    ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST">
      <saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">{issuer}</saml:Issuer>
    </samlp:AuthnRequest>"""

    return saml_request.strip()

def deflate_and_base64_encode(xml_str):
    deflated = zlib.compress(xml_str.encode('utf-8'))[2:-4]
    return base64.b64encode(deflated).decode('utf-8')

def build_saml_url(keycloak_sso_url, saml_request, relay_state=None):
    query = {
        'SAMLRequest': saml_request
    }
    if relay_state:
        query['RelayState'] = relay_state
    return f"{keycloak_sso_url}?{urllib.parse.urlencode(query)}"

app = Flask(__name__)
realm = 'bnp'
client_id = 'app'

HTML_TEMPLATE = """
<!DOCTYPE html>
<html>
<head><title>SAML Assertion</title></head>
<body>
<h2>SAML Assertion Received</h2>
<pre>{{ saml }}</pre>
</body>
</html>
"""

@app.route('/', methods=['GET', 'POST'])
def saml_response():
    if request.method == 'POST':
        saml_response = request.form.get('SAMLResponse')
        if saml_response:
            try:
                decoded = base64.b64decode(saml_response).decode('utf-8', errors='replace')

                element = ET.XML(decoded)
                ET.indent(element)
                samlxml = ET.tostring(element, encoding='unicode')

                return render_template_string(HTML_TEMPLATE, saml=samlxml)
            except Exception as e:
                return f"<h2>Failed to decode SAMLResponse</h2><pre>{e}</pre>"
    return '''
        <h2>Waiting for SAML response...</h2>
        <p>Please login via <a href="/sso">Keycloak SSO</a>.</p>
    '''

@app.route('/sso')
def sso_redirect():
    keycloak_host = 'http://localhost:8080'
    realm = 'acme'
    client_id = 'acme'
    acs_url = 'http://localhost:5000/'  # Your SP's Assertion Consumer Service URL
    relay_state = 'optional-state-value'
    destination = f"{keycloak_host}/auth/realms/{realm}/protocol/saml"
    keycloak_sso_url = destination

    saml_request_xml = generate_saml_authn_request(client_id, destination, acs_url)
    encoded_request = deflate_and_base64_encode(saml_request_xml)
    redirect_url = build_saml_url(keycloak_sso_url, encoded_request, relay_state)


    return f'<meta http-equiv="refresh" content="0; url={redirect_url}">'