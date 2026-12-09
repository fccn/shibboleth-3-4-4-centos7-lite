package pt.fccn.idp.cc;

import static org.junit.Assert.assertEquals;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Base64;

import org.junit.BeforeClass;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import org.opensaml.core.config.InitializationService;
import org.opensaml.security.x509.BasicX509Credential;

public class SigningCertificatesTest {

    @Rule
    public TemporaryFolder folder = new TemporaryFolder();

    @BeforeClass
    public static void setUp() throws Exception {
        InitializationService.initialize();
    }

    private File pem(final String name, final BasicX509Credential credential) throws Exception {
        final File file = folder.newFile(name);
        final String pem = "-----BEGIN CERTIFICATE-----\n"
                + Base64.getMimeEncoder().encodeToString(credential.getEntityCertificate().getEncoded())
                + "\n-----END CERTIFICATE-----\n";
        Files.write(file.toPath(), pem.getBytes(StandardCharsets.US_ASCII));
        return file;
    }

    @Test
    public void loadsEveryListedCertificate() throws Exception {
        final File current = pem("current.pem", TestResponses.newCredential("current"));
        final File next = pem("next.pem", TestResponses.newCredential("next"));
        assertEquals(2, SigningCertificates.load(current + " , " + next + ";").size());
    }

    @Test(expected = IllegalArgumentException.class)
    public void refusesAnEmptyList() {
        SigningCertificates.load(" ; ");
    }

    @Test(expected = IllegalArgumentException.class)
    public void refusesAMissingFile() {
        SigningCertificates.load("/nonexistent/autenticacao.gov.pem");
    }
}
