import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;

import net.shibboleth.idp.authn.ExternalAuthentication;

import org.joda.time.DateTime;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import org.opensaml.core.config.InitializationService;
import org.opensaml.security.x509.BasicX509Credential;

import pt.fccn.idp.cc.TestResponses;
import pt.fccn.idp.cc.TestResponses.Spec;

/** doPost with stand-in request, session and response objects, and without the IdP login flow. */
public class CCExternalAuthServletTest {

    private static final String KEY = "e1s1";

    private static BasicX509Credential ama;
    private static BasicX509Credential otherProvider;

    @Rule
    public TemporaryFolder folder = new TemporaryFolder();

    private CCExternalAuthServlet servlet;
    private Map<String, Object> session;
    private final List<String> finished = Collections.synchronizedList(new ArrayList<String>());

    @BeforeClass
    public static void setUpClass() throws Exception {
        InitializationService.initialize();
        ama = TestResponses.newCredential("idp.saml.autenticacao.gov.pt");
        otherProvider = TestResponses.newCredential("another service provider");
    }

    @Before
    public void setUp() throws Exception {
        servlet = new CCExternalAuthServlet();
        servlet.propertiesPath = writeProperties(writePem(ama)).getPath();
        // Records how the login was finished: the principal, or the authentication error.
        servlet.flow = new CCExternalAuthServlet.Flow() {
            @Override
            public String start(final HttpServletRequest request) {
                throw new UnsupportedOperationException();
            }

            @Override
            public void finish(final String key, final HttpServletRequest request, final HttpServletResponse response) {
                final Object principal = request.getAttribute(ExternalAuthentication.PRINCIPAL_NAME_KEY);
                finished.add(key + " " + (principal != null ? "principal=" + principal
                        : "error=" + request.getAttribute(ExternalAuthentication.AUTHENTICATION_ERROR_KEY)));
            }
        };
        session = new ConcurrentHashMap<>();
        session.put(CCExternalAuthServlet.PENDING_REQUEST_PREFIX + KEY, TestResponses.REQUEST_ID);
    }

    @Test
    public void completesALogin() throws Exception {
        final Spec spec = new Spec(new DateTime());
        spec.recipient = TestResponses.SP_ISSUER;
        spec.notAvailable = new String[] {TestResponses.NO_DOCUMENTO};
        spec.extraAttributes.put(TestResponses.NIF, new String[] {"123456789"});
        spec.extraAttributes.put("org.example.unrelatedSessionKey", new String[] {"overwritten"});
        session.put(TestResponses.NOME, "a previous login");

        assertEquals(0, post(signed(spec)));

        assertEquals(Collections.singletonList(KEY + " principal=12345678"), finished);
        assertEquals("12345678", session.get(TestResponses.NIC));
        assertEquals("Maria;José", session.get(TestResponses.NOME));
        assertEquals("123456789", session.get(TestResponses.NIF));
        // NotAvailable: stored as "", because the attribute resolver calls length() on it.
        assertEquals("", session.get(TestResponses.NO_DOCUMENTO));
        // Requested but absent from the Response: "" too, never a value of a previous login.
        assertEquals("", session.get("http://interop.gov.pt/MDC/Cidadao/Nacionalidade"));
        // Not requested: never written to the session.
        assertFalse(session.containsKey("org.example.unrelatedSessionKey"));
        assertFalse(session.containsKey(CCExternalAuthServlet.PENDING_REQUEST_PREFIX + KEY));
    }

    @Test
    public void completesALoginOnlyOnce() throws Exception {
        final String response = signed(new Spec(new DateTime()));
        assertEquals(0, post(response));
        assertEquals(HttpServletResponse.SC_BAD_REQUEST, post(response));
        assertEquals(1, finished.size());
    }

    @Test
    public void completesALoginOnceUnderConcurrentPosts() throws Exception {
        final String response = signed(new Spec(new DateTime()));
        final ExecutorService pool = Executors.newFixedThreadPool(8);
        final CountDownLatch start = new CountDownLatch(1);
        final List<Integer> statuses = Collections.synchronizedList(new ArrayList<Integer>());
        for (int i = 0; i < 8; i++) {
            pool.submit(() -> {
                start.await();
                statuses.add(post(response));
                return null;
            });
        }
        start.countDown();
        pool.shutdown();
        assertTrue(pool.awaitTermination(60, TimeUnit.SECONDS));
        assertEquals(8, statuses.size());
        assertEquals(1, finished.size());
        assertEquals(7, Collections.frequency(statuses, HttpServletResponse.SC_BAD_REQUEST));
    }

    @Test
    public void endsACancelledLoginWithNoCredentials() throws Exception {
        // Autenticação.gov signs its refusals (seen in production on 2026-12-03).
        final Spec spec = new Spec(new DateTime());
        spec.status = "urn:oasis:names:tc:SAML:2.0:status:Responder";
        spec.withAssertion = false;
        assertEquals(0, post(signed(spec)));
        assertEquals(Collections.singletonList(KEY + " error=NoCredentials"), finished);
        assertNull(session.get(TestResponses.NIC));
    }

    @Test
    public void endsALoginWhoseSignedAnswerFailsAcheckWithInvalidCredentials() throws Exception {
        final Spec spec = new Spec(new DateTime());
        spec.audience = "https://another-service-provider.example";
        assertEquals(0, post(signed(spec)));
        assertEquals(Collections.singletonList(KEY + " error=InvalidCredentials"), finished);
        assertNull(session.get(TestResponses.NIC));
    }

    @Test
    public void leavesTheLoginPendingOnAForgedResponse() throws Exception {
        final String forged = TestResponses.encode(TestResponses.build(new Spec(new DateTime()), otherProvider).getDOM());
        assertEquals(HttpServletResponse.SC_BAD_REQUEST, post(forged));
        final String unsigned = TestResponses.encode(TestResponses.build(new Spec(new DateTime()), null).getDOM());
        assertEquals(HttpServletResponse.SC_BAD_REQUEST, post(unsigned));
        assertEquals(HttpServletResponse.SC_BAD_REQUEST, post("not base64 !"));
        assertTrue(finished.isEmpty());
        // The genuine answer still completes the login.
        assertEquals(0, post(signed(new Spec(new DateTime()))));
        assertEquals(Collections.singletonList(KEY + " principal=12345678"), finished);
    }

    @Test
    public void rejectsAPostWithoutAPendingLogin() throws Exception {
        session.clear();
        assertEquals(HttpServletResponse.SC_BAD_REQUEST, post(signed(new Spec(new DateTime()))));
        assertEquals(HttpServletResponse.SC_BAD_REQUEST, postWithoutSession(signed(new Spec(new DateTime()))));
        assertTrue(finished.isEmpty());
    }

    @Test
    public void reportsAMisconfigurationWithoutEndingTheLogin() throws Exception {
        servlet.propertiesPath = writeProperties(new File(folder.getRoot(), "missing.pem")).getPath();
        assertEquals(HttpServletResponse.SC_INTERNAL_SERVER_ERROR, post(signed(new Spec(new DateTime()))));
        assertTrue(finished.isEmpty());
        assertTrue(session.containsKey(CCExternalAuthServlet.PENDING_REQUEST_PREFIX + KEY));
    }

    // ---- helpers ----

    private static String signed(final Spec spec) throws Exception {
        return TestResponses.encode(TestResponses.build(spec, ama).getDOM());
    }

    /** @return the status of sendError, or 0 when the servlet finished the login */
    private int post(final String samlResponse) throws Exception {
        return post(samlResponse, session(session));
    }

    private int postWithoutSession(final String samlResponse) throws Exception {
        return post(samlResponse, null);
    }

    private int post(final String samlResponse, final HttpSession httpSession) throws Exception {
        final Map<String, Object> attributes = new ConcurrentHashMap<>();
        final HttpServletRequest request = proxy(HttpServletRequest.class, (method, args) -> {
            switch (method) {
                case "getParameter":
                    return "RelayState".equals(args[0]) ? KEY : "SAMLResponse".equals(args[0]) ? samlResponse : null;
                case "getSession":
                    return httpSession;
                case "setAttribute":
                    attributes.put((String) args[0], args[1]);
                    return null;
                case "getAttribute":
                    return attributes.get(args[0]);
                default:
                    throw new UnsupportedOperationException(method);
            }
        });
        final int[] status = {0};
        final HttpServletResponse response = proxy(HttpServletResponse.class, (method, args) -> {
            if ("sendError".equals(method)) {
                status[0] = (Integer) args[0];
                return null;
            }
            throw new UnsupportedOperationException(method);
        });
        servlet.doPost(request, response);
        return status[0];
    }

    private static HttpSession session(final Map<String, Object> attributes) {
        return proxy(HttpSession.class, (method, args) -> {
            switch (method) {
                case "getId":
                    return "session-1";
                case "getAttribute":
                    return attributes.get(args[0]);
                case "setAttribute":
                    attributes.put((String) args[0], args[1]);
                    return null;
                case "removeAttribute":
                    attributes.remove(args[0]);
                    return null;
                default:
                    throw new UnsupportedOperationException(method);
            }
        });
    }

    private interface Handler {
        Object handle(String method, Object[] args) throws Exception;
    }

    private static <T> T proxy(final Class<T> type, final Handler handler) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {type},
                (target, method, args) -> handler.handle(method.getName(), args)));
    }

    private File writePem(final BasicX509Credential credential) throws Exception {
        final File pem = folder.newFile("ama.pem");
        final String body = Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII))
                .encodeToString(credential.getEntityCertificate().getEncoded());
        Files.write(pem.toPath(), ("-----BEGIN CERTIFICATE-----\n" + body + "\n-----END CERTIFICATE-----\n")
                .getBytes(StandardCharsets.US_ASCII));
        return pem;
    }

    private File writeProperties(final File certificate) throws Exception {
        final Properties properties = new Properties();
        properties.setProperty("idp.external.assertionURL", TestResponses.ACS);
        properties.setProperty("idp.external.issuer", TestResponses.SP_ISSUER);
        properties.setProperty("idp.external.ama.issuer", TestResponses.AMA_ISSUER);
        properties.setProperty("idp.external.ama.signingCertificates", certificate.getPath());
        properties.setProperty("idp.external.ccID", TestResponses.NIC);
        properties.setProperty("idp.external.ccAttributes", String.join(";", TestResponses.NOME, TestResponses.NIF,
                TestResponses.NO_DOCUMENTO, "http://interop.gov.pt/MDC/Cidadao/Nacionalidade"));
        final File file = folder.newFile();
        try (Writer out = new OutputStreamWriter(new FileOutputStream(file), StandardCharsets.ISO_8859_1)) {
            properties.store(out, null);
        }
        return file;
    }
}
