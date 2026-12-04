package pt.fccn.idp.cc;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;

import org.opensaml.security.credential.Credential;
import org.opensaml.security.x509.BasicX509Credential;

/** Loads the pinned Autenticação.gov signing certificates from PEM or DER files. */
public final class SigningCertificates {

    private SigningCertificates() {
    }

    /**
     * @param paths a list of certificate files, separated by commas or semicolons
     * @return one credential per certificate
     * @throws IllegalArgumentException if the list is empty or a file cannot be read
     */
    public static List<Credential> load(final String paths) {
        final List<Credential> credentials = new ArrayList<>();
        if (paths != null) {
            for (final String path : paths.split("[,;]")) {
                if (path.trim().isEmpty()) {
                    continue;
                }
                try (InputStream in = Files.newInputStream(Paths.get(path.trim()))) {
                    final X509Certificate certificate = (X509Certificate)
                            CertificateFactory.getInstance("X.509").generateCertificate(in);
                    credentials.add(new BasicX509Credential(certificate));
                } catch (final IOException | CertificateException e) {
                    throw new IllegalArgumentException("cannot read the Autenticação.gov signing certificate "
                            + path.trim() + ": " + e.getMessage(), e);
                }
            }
        }
        if (credentials.isEmpty()) {
            throw new IllegalArgumentException("no Autenticação.gov signing certificate configured");
        }
        return credentials;
    }
}
