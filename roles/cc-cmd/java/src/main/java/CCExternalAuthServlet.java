import java.io.IOException;
import java.io.InputStream;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.GregorianCalendar;
import java.util.List;
import java.util.Properties;
import java.util.UUID;

import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;
import javax.xml.bind.JAXBContext;
import javax.xml.bind.JAXBElement;
import javax.xml.bind.JAXBException;
import javax.xml.bind.Marshaller;
import javax.xml.crypto.dsig.Reference;
import javax.xml.crypto.dsig.SignedInfo;
import javax.xml.crypto.dsig.XMLSignature;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.dom.DOMSignContext;
import javax.xml.crypto.dsig.keyinfo.KeyInfo;
import javax.xml.crypto.dsig.keyinfo.KeyInfoFactory;
import javax.xml.crypto.dsig.keyinfo.X509Data;
import javax.xml.crypto.dsig.spec.C14NMethodParameterSpec;
import javax.xml.crypto.dsig.spec.TransformParameterSpec;
import javax.xml.datatype.DatatypeFactory;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.transform.Transformer;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.dom.DOMResult;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;

import net.shibboleth.idp.authn.ExternalAuthentication;
import net.shibboleth.idp.authn.ExternalAuthenticationException;
import oasis.names.tc.saml._2_0.assertion.NameIDType;
import oasis.names.tc.saml._2_0.protocol.AuthnRequestType;
import oasis.names.tc.saml._2_0.protocol.ExtensionsType;
import oasis.names.tc.saml._2_0.protocol.ObjectFactory;

import org.joda.time.DateTime;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

import pt.fccn.idp.cc.AutenticacaoGovResponseValidator;
import pt.fccn.idp.cc.AutenticacaoGovResponseValidator.Result;
import pt.fccn.idp.cc.AutenticacaoGovResponseValidator.ValidationException;
import pt.fccn.idp.cc.SigningCertificates;

/**
 * External authentication of the Shibboleth IdP with the Cartão de Cidadão / Chave Móvel Digital,
 * through Autenticação.gov (SAML 2.0, HTTP-POST binding).
 *
 * <p>GET starts the login: it sends a signed AuthnRequest to Autenticação.gov and remembers its ID in
 * the session. POST receives the Response, which is only used after
 * {@link AutenticacaoGovResponseValidator} has checked its signature against the pinned
 * Autenticação.gov certificates and that it answers that AuthnRequest.</p>
 *
 * <p>Stays in the default package: {@code web.xml} maps it as {@code CCExternalAuthServlet}.</p>
 */
public class CCExternalAuthServlet extends HttpServlet {

    private static final long serialVersionUID = 2L;

    private static final Logger LOG = LoggerFactory.getLogger(CCExternalAuthServlet.class);

    /** Session attribute prefix for the pending AuthnRequest ID, followed by the RelayState. */
    static final String PENDING_REQUEST_PREFIX = CCExternalAuthServlet.class.getName() + ".authnRequestId.";

    private static final long DEFAULT_CLOCK_SKEW_SECONDS = 180;
    private static final long DEFAULT_MAX_RESPONSE_AGE_SECONDS = 300;

    /** Locks striped by session ID: Tomcat may hand out a different HttpSession facade per request. */
    private static final Object[] SESSION_LOCKS = new Object[64];

    static {
        for (int i = 0; i < SESSION_LOCKS.length; i++) {
            SESSION_LOCKS[i] = new Object();
        }
    }

    private static Object sessionLock(final HttpSession session) {
        return SESSION_LOCKS[Math.floorMod(session.getId().hashCode(), SESSION_LOCKS.length)];
    }

    /** The IdP's external-authentication calls; replaced in tests, which have no IdP flow. */
    interface Flow {
        String start(HttpServletRequest request) throws ExternalAuthenticationException;

        void finish(String key, HttpServletRequest request, HttpServletResponse response)
                throws ExternalAuthenticationException, IOException;
    }

    static final Flow IDP_FLOW = new Flow() {
        @Override
        public String start(final HttpServletRequest request) throws ExternalAuthenticationException {
            return ExternalAuthentication.startExternalAuthentication(request);
        }

        @Override
        public void finish(final String key, final HttpServletRequest request, final HttpServletResponse response)
                throws ExternalAuthenticationException, IOException {
            ExternalAuthentication.finishExternalAuthentication(key, request, response);
        }
    };

    Flow flow = IDP_FLOW;

    String propertiesPath;

    @Override
    public void init() throws ServletException {
        final String idpHome = getServletContext().getInitParameter("idp.base");
        propertiesPath = Paths.get(idpHome, "conf", "idp-custom.properties").toString();
    }

    @Override
    public void doGet(final HttpServletRequest request, final HttpServletResponse response)
            throws IOException, ServletException {
        final Properties prop = loadProperties();
        try {
            final String key = flow.start(request);
            final String requestId = "_" + UUID.randomUUID().toString();
            final String message = buildAuthnRequest(prop, requestId);
            if (message == null) {
                throw new ServletException("cannot build the AuthnRequest to Autenticação.gov");
            }
            final HttpSession session = request.getSession();
            synchronized (sessionLock(session)) {
                session.setAttribute(PENDING_REQUEST_PREFIX + key, requestId);
            }

            final String action = prop.getProperty("idp.external.ama");
            response.setContentType("text/html;charset=UTF-8");
            response.setHeader("Cache-Control", "no-store");
            final PrintWriter out = response.getWriter();
            out.write("<html><body onload=\"document.forms[0].submit()\">");
            out.write("<form action=\"" + escapeHtml(action) + "\" method=\"post\">");
            out.write("<input type=\"hidden\" name=\"RelayState\" value=\"" + escapeHtml(key) + "\" />");
            out.write("<input type=\"hidden\" name=\"SAMLRequest\" value=\"" + escapeHtml(message) + "\"/>");
            out.write("<noscript><div><input type=\"submit\" value=\"Continue\" /></div></noscript>");
            out.write("</form></body></html>");
        } catch (final ExternalAuthenticationException e) {
            throw new ServletException("Error processing external authentication request", e);
        }
    }

    @Override
    public void doPost(final HttpServletRequest request, final HttpServletResponse response)
            throws IOException, ServletException {
        final String relayState = request.getParameter("RelayState");
        final HttpSession session = request.getSession(false);
        final String pendingKey = PENDING_REQUEST_PREFIX + relayState;
        final Object pending = relayState == null || session == null ? null : session.getAttribute(pendingKey);
        if (!(pending instanceof String)) {
            // Nothing to complete: unknown or reused RelayState, or no session. The login flow, if any,
            // is left untouched, so a stray or forged POST cannot end someone's login.
            LOG.warn("Rejected Autenticação.gov response: no AuthnRequest is pending for this RelayState");
            response.sendError(HttpServletResponse.SC_BAD_REQUEST, "No Cartão de Cidadão login in progress");
            return;
        }
        final String expectedRequestId = (String) pending;

        final Properties prop = loadProperties();
        final AutenticacaoGovResponseValidator validator;
        try {
            validator = new AutenticacaoGovResponseValidator(settings(prop));
        } catch (final IllegalArgumentException e) {
            LOG.error("Cartão de Cidadão login is misconfigured: {}", ValidationException.sanitize(e.getMessage()));
            response.sendError(HttpServletResponse.SC_INTERNAL_SERVER_ERROR, "Cartão de Cidadão login is unavailable");
            return;
        }
        Result result = null;
        boolean failedAfterVerification = false;
        try {
            result = validator.validate(request.getParameter("SAMLResponse"), expectedRequestId, new DateTime());
        } catch (final ValidationException e) {
            LOG.warn("Rejected Autenticação.gov response: {}", e.getMessage());
            failedAfterVerification = e.isAfterVerification();
        }
        if (result == null && !failedAfterVerification) {
            // Not a signed answer to this login: reject it and leave the login pending.
            response.sendError(HttpServletResponse.SC_BAD_REQUEST, "Invalid Autenticação.gov response");
            return;
        }

        // A signed answer to this login (success, refusal or failed checks). Claim the AuthnRequest
        // atomically, so only one POST completes the login.
        synchronized (sessionLock(session)) {
            if (!expectedRequestId.equals(session.getAttribute(pendingKey))) {
                LOG.warn("Rejected Autenticação.gov response: this login was already completed");
                response.sendError(HttpServletResponse.SC_BAD_REQUEST, "This login was already completed");
                return;
            }
            session.removeAttribute(pendingKey);
        }

        try {
            if (result != null && result.isSuccess()) {
                storeAttributes(session, prop, result);
                request.setAttribute(ExternalAuthentication.PRINCIPAL_NAME_KEY, result.getNic());
            } else if (result != null) {
                LOG.info("Autenticação.gov login not completed: status {}", result.getStatusCode());
                request.setAttribute(ExternalAuthentication.AUTHENTICATION_ERROR_KEY, "NoCredentials");
            } else {
                request.setAttribute(ExternalAuthentication.AUTHENTICATION_ERROR_KEY, "InvalidCredentials");
            }
            flow.finish(relayState, request, response);
        } catch (final ExternalAuthenticationException e) {
            throw new ServletException("Error processing external authentication request", e);
        }
    }

    /**
     * Puts the attributes where the attribute resolver reads them: session attributes named after the
     * Autenticação.gov attribute, multiple values joined by ";". Only the NIC and the attributes we
     * request ({@code idp.external.ccAttributes}) are written, each one on every login, so no value of a
     * previous login in the same session survives and the Response cannot set any other session key.
     * An attribute without a value (Autenticação.gov sends one it does not have as NotAvailable) is
     * stored as "", as before: the attribute resolver calls length() on some of them without a null check.
     */
    private static void storeAttributes(final HttpSession session, final Properties prop, final Result result) {
        final String nicName = prop.getProperty("idp.external.ccID", "").trim();
        session.setAttribute(nicName, result.getNic());
        for (final String configured : prop.getProperty("idp.external.ccAttributes", "").split(";")) {
            final String name = configured.trim();
            if (name.isEmpty() || name.equals(nicName)) {
                continue;
            }
            final List<String> values = result.getAttributes().get(name);
            session.setAttribute(name, values == null ? "" : String.join(";", values));
        }
    }

    static AutenticacaoGovResponseValidator.Settings settings(final Properties prop) {
        return new AutenticacaoGovResponseValidator.Settings(
                prop.getProperty("idp.external.assertionURL"),
                prop.getProperty("idp.external.issuer"),
                prop.getProperty("idp.external.ama.issuer"),
                SigningCertificates.load(prop.getProperty("idp.external.ama.signingCertificates")),
                prop.getProperty("idp.external.ccID"),
                1000L * seconds(prop, "idp.external.ama.clockSkewSeconds", DEFAULT_CLOCK_SKEW_SECONDS),
                1000L * seconds(prop, "idp.external.ama.maxResponseAgeSeconds", DEFAULT_MAX_RESPONSE_AGE_SECONDS));
    }

    private static long seconds(final Properties prop, final String name, final long defaultValue) {
        final String value = prop.getProperty(name);
        return value == null || value.trim().isEmpty() ? defaultValue : Long.parseLong(value.trim());
    }

    /** Read on every request, as before, so a change to idp-custom.properties needs no restart. */
    private Properties loadProperties() throws ServletException {
        final Properties prop = new Properties();
        try (InputStream in = Files.newInputStream(Paths.get(propertiesPath))) {
            prop.load(in);
        } catch (final IOException e) {
            throw new ServletException("cannot read " + propertiesPath, e);
        }
        return prop;
    }

    static String escapeHtml(final String value) {
        if (value == null) {
            return "";
        }
        final StringBuilder escaped = new StringBuilder(value.length());
        for (final char c : value.toCharArray()) {
            switch (c) {
                case '&': escaped.append("&amp;"); break;
                case '<': escaped.append("&lt;"); break;
                case '>': escaped.append("&gt;"); break;
                case '"': escaped.append("&quot;"); break;
                case '\'': escaped.append("&#39;"); break;
                default: escaped.append(c);
            }
        }
        return escaped.toString();
    }

    // ---- AuthnRequest: unchanged from the previous servlet, apart from the ID being passed in. ----

    private String buildAuthnRequest(final Properties prop, final String requestId) {
        final AuthnRequestType authnRequest = new AuthnRequestType();
        authnRequest.setID(requestId);
        authnRequest.setVersion("2.0");
        try {
            final GregorianCalendar now = new GregorianCalendar();
            authnRequest.setIssueInstant(DatatypeFactory.newInstance().newXMLGregorianCalendar(now));
        } catch (final javax.xml.datatype.DatatypeConfigurationException e) {
            LOG.error("Authentication error - buildAssertion 1 - {}", e.getLocalizedMessage());
        }
        authnRequest.setDestination(prop.getProperty("idp.external.ama"));
        authnRequest.setForceAuthn(true);
        authnRequest.setIsPassive(false);
        authnRequest.setConsent("urn:oasis:names:tc:SAML:2.0:consent:unspecified");
        authnRequest.setProtocolBinding("urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST");
        authnRequest.setAssertionConsumerServiceURL(prop.getProperty("idp.external.assertionURL"));
        authnRequest.setProviderName(prop.getProperty("idp.external.providerName"));
        final NameIDType issuer = new NameIDType();
        issuer.setValue(prop.getProperty("idp.external.issuer"));
        authnRequest.setIssuer(issuer);
        authnRequest.setExtensions(new ExtensionsType());
        try {
            final Document document = DocumentBuilderFactory.newInstance().newDocumentBuilder().newDocument();
            final String attributeNs = prop.getProperty("idp.external.attributeNS");
            final Element level = document.createElementNS(attributeNs, "FAAALevel");
            level.appendChild(document.createTextNode(prop.getProperty("idp.external.FAAALevel")));
            final Element requestedAttributes = document.createElementNS(attributeNs, "RequestedAttributes");
            requestedAttributes.appendChild(
                    requestedAttribute(document, attributeNs, prop.getProperty("idp.external.ccID")));
            for (final String name : prop.getProperty("idp.external.ccAttributes").split(";")) {
                requestedAttributes.appendChild(requestedAttribute(document, attributeNs, name));
            }
            authnRequest.getExtensions().getAny().add(requestedAttributes);
            authnRequest.getExtensions().getAny().add(level);
        } catch (final javax.xml.parsers.ParserConfigurationException e) {
            LOG.error("Authentication error - buildAssertion 1 - {}", e.getLocalizedMessage());
        }
        final Document doc = marshal(authnRequest);
        final String signed = doc == null ? null : sign(prop, doc);
        return signed == null ? null
                : java.util.Base64.getEncoder().encodeToString(signed.getBytes(StandardCharsets.UTF_8));
    }

    private static Element requestedAttribute(final Document document, final String attributeNs, final String name) {
        final Element element = document.createElementNS(attributeNs, "RequestedAttribute");
        element.setAttribute("Name", name);
        element.setAttribute("NameFormat", "urn:oasis:names:tc:SAML:2.0:attrname-format:uri");
        element.setAttribute("isRequired", Boolean.toString(true));
        return element;
    }

    private static Document marshal(final AuthnRequestType authnRequest) {
        try {
            final Marshaller marshaller = JAXBContext.newInstance(AuthnRequestType.class).createMarshaller();
            final JAXBElement<AuthnRequestType> element = new ObjectFactory().createAuthnRequest(authnRequest);
            final DOMResult result = new DOMResult();
            marshaller.marshal(element, result);
            return (Document) result.getNode();
        } catch (final JAXBException e) {
            LOG.error("Authentication error - marshallToDocument - {}", e.getLocalizedMessage());
            return null;
        }
    }

    private static String sign(final Properties prop, final Document doc) {
        try {
            String id = "";
            final NodeList requests = doc.getElementsByTagName("ns3:AuthnRequest");
            for (int i = 0; i < requests.getLength(); i++) {
                final Element element = (Element) requests.item(i);
                id = element.getAttribute("ID");
                element.setIdAttribute("ID", true);
            }
            final XMLSignatureFactory factory = XMLSignatureFactory.getInstance("DOM");
            final Reference reference = factory.newReference("#" + id,
                    factory.newDigestMethod("http://www.w3.org/2000/09/xmldsig#sha1", null),
                    Collections.singletonList(factory.newTransform(
                            "http://www.w3.org/2000/09/xmldsig#enveloped-signature", (TransformParameterSpec) null)),
                    null, null);
            final SignedInfo signedInfo = factory.newSignedInfo(
                    factory.newCanonicalizationMethod("http://www.w3.org/TR/2001/REC-xml-c14n-20010315",
                            (C14NMethodParameterSpec) null),
                    factory.newSignatureMethod("http://www.w3.org/2000/09/xmldsig#rsa-sha1", null),
                    Collections.singletonList(reference));

            final char[] password = prop.getProperty("idp.external.keystore.password").toCharArray();
            final KeyStore keyStore = KeyStore.getInstance(prop.getProperty("idp.external.keystore.type"));
            try (InputStream in = Files.newInputStream(Paths.get(prop.getProperty("idp.external.keystore.location")))) {
                keyStore.load(in, password);
            }
            final KeyStore.PrivateKeyEntry keyEntry = (KeyStore.PrivateKeyEntry) keyStore.getEntry(
                    prop.getProperty("idp.external.keystore.alias"), new KeyStore.PasswordProtection(password));
            final X509Certificate certificate = (X509Certificate) keyEntry.getCertificate();
            final KeyInfoFactory keyInfoFactory = factory.getKeyInfoFactory();
            final List<Object> x509Content = new ArrayList<>();
            x509Content.add(certificate.getSubjectX500Principal().getName());
            x509Content.add(certificate);
            final X509Data x509Data = keyInfoFactory.newX509Data(x509Content);
            final KeyInfo keyInfo = keyInfoFactory.newKeyInfo(Collections.singletonList(x509Data));
            final DOMSignContext signContext = new DOMSignContext(keyEntry.getPrivateKey(), doc.getDocumentElement(),
                    doc.getElementsByTagNameNS("urn:oasis:names:tc:SAML:2.0:protocol", "Extensions").item(0));
            final XMLSignature signature = factory.newXMLSignature(signedInfo, keyInfo);
            signature.sign(signContext);

            final StringWriter writer = new StringWriter();
            final Transformer transformer = TransformerFactory.newInstance().newTransformer();
            transformer.setOutputProperty("omit-xml-declaration", "yes");
            transformer.transform(new DOMSource(doc), new StreamResult(writer));
            return writer.toString();
        } catch (final Exception e) {
            LOG.error("Authentication error - justDoIt - {}", e.getLocalizedMessage());
            return null;
        }
    }
}
