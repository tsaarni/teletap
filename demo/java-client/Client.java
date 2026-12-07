// Client sends a GET to a URL every 500 ms over a new connection, with HTTP/2 when the server offers it.
// It trusts any server certificate: demo only.

import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.cert.X509Certificate;
import java.time.Duration;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509ExtendedTrustManager;

public class Client {
    public static void main(String[] args) throws Exception {
        URI uri = URI.create(args[0]);
        SSLContext ssl = SSLContext.getInstance("TLS");
        ssl.init(null, new TrustManager[] {new TrustAll()}, null);
        HttpRequest req = HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(5)).build();
        while (true) {
            // A new client per request: every request has its own TLS handshake.
            try (HttpClient c = HttpClient.newBuilder().sslContext(ssl).build()) {
                HttpResponse<String> resp = c.send(req, HttpResponse.BodyHandlers.ofString());
                System.out.println(resp.version() + " " + resp.statusCode());
            } catch (Exception e) {
                System.out.println("error: " + e);
            }
            Thread.sleep(500);
        }
    }

    // An extended trust manager, so that JSSE does not add a host name check either.
    static class TrustAll extends X509ExtendedTrustManager {
        public void checkClientTrusted(X509Certificate[] c, String a) {}
        public void checkServerTrusted(X509Certificate[] c, String a) {}
        public void checkClientTrusted(X509Certificate[] c, String a, Socket s) {}
        public void checkServerTrusted(X509Certificate[] c, String a, Socket s) {}
        public void checkClientTrusted(X509Certificate[] c, String a, SSLEngine e) {}
        public void checkServerTrusted(X509Certificate[] c, String a, SSLEngine e) {}
        public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
    }
}
