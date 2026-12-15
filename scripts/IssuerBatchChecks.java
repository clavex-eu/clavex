// Feed actual handler exchanges to unmodified upstream issuer conditions.
// No protocol values or upstream log payloads leave this local process.
import java.io.InputStreamReader;
import java.lang.reflect.Proxy;
import java.util.Map;
import com.google.gson.*;
import net.openid.conformance.condition.AbstractCondition;
import net.openid.conformance.condition.Condition.ConditionResult;
import net.openid.conformance.logging.*;
import net.openid.conformance.testmodule.Environment;
import net.openid.conformance.vci10issuer.condition.*;

class IssuerBatchChecks {
    public static void main(String[] args) throws Exception {
        var input = JsonParser.parseReader(new InputStreamReader(System.in)).getAsJsonObject();
        var env = new Environment();
        env.putObject("vci", input);
        var list = new JsonArray();
        for (var item : input.getAsJsonArray("credentials"))
            list.add(item.getAsJsonObject().get("credential"));
        var extracted = new JsonObject();
        extracted.add("list", list);
        env.putObject("extracted_credentials", extracted);
        env.putObject("vci_batch_proof_public_jwks", input);
        env.putInteger("vci_batch_requested_proof_count", input.getAsJsonArray("keys").size());
        var sink = (EventLog)Proxy.newProxyInstance(EventLog.class.getClassLoader(),
            new Class[]{EventLog.class}, (p,m,a) -> null);
        for (var check : new AbstractCondition[]{
                new VCIValidateBatchCredentialIssuanceMetadata(),
                new VCIEnsureNotMoreCredentialsThanRequestedProofs(),
                new VCIExtractBatchSdJwtBindingKeys(),
                new VCIEnsureBatchBindingKeysAreDistinct(),
                new VCIEnsureBatchBindingKeysMatchSentProofKeys()}) {
            check.setProperties("local", new TestInstanceEventLog("local",Map.of(),sink),ConditionResult.FAILURE);
            check.evaluate(env);
            System.out.println(check.getClass().getSimpleName());
        }
    }
}
