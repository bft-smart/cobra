package confidential.resharing;

import bftsmart.reconfiguration.Reconfiguration;
import bftsmart.reconfiguration.ReconfigureReply;
import bftsmart.reconfiguration.views.View;
import com.google.gson.Gson;
import com.google.gson.stream.JsonReader;

import java.io.FileNotFoundException;
import java.io.FileReader;

/**
 * @author robin
 */
public class ResharingClient {
	public static void main(String[] args) {
		int id = Integer.parseInt(args[0]);
		int f = Integer.parseInt(args[1]);

		Reconfiguration rec = new Reconfiguration(id, "", null);
		rec.connect();
		rec.setF(f);
		ReconfigureReply r = rec.execute();
		rec.close();
	}
}
