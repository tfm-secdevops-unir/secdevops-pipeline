import java.io.File;
import javax.xml.parsers.DocumentBuilderFactory;
import org.w3c.dom.Document;

public class App {
    static Document leer(File archivo) throws Exception {
        DocumentBuilderFactory fabrica = DocumentBuilderFactory.newInstance();
        return fabrica.newDocumentBuilder().parse(archivo);
    }

    public static void main(String[] args) {
        System.out.println("ok");
    }
}
