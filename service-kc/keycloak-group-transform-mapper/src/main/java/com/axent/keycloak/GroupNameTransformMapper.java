package com.axent.keycloak;

import org.jboss.logging.Logger;
import org.keycloak.dom.saml.v2.assertion.AttributeStatementType;
import org.keycloak.dom.saml.v2.assertion.AttributeType;
import org.keycloak.models.AuthenticatedClientSessionModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.ProtocolMapperModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.GroupModel;
import org.keycloak.protocol.saml.mappers.AbstractSAMLProtocolMapper;
import org.keycloak.protocol.saml.mappers.AttributeStatementHelper;
import org.keycloak.protocol.saml.mappers.SAMLAttributeStatementMapper;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.provider.ProviderConfigurationBuilder;

import java.io.File;
import java.io.IOException;
import java.util.*;
import java.util.stream.Collectors;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.databind.ObjectMapper;

public class GroupNameTransformMapper extends AbstractSAMLProtocolMapper implements SAMLAttributeStatementMapper {

    private static final Logger LOG = Logger.getLogger(GroupNameTransformMapper.class);

    public static final String PROVIDER_ID = "saml-role-mapping-mapper";

    private static final String CONF_ROLE_MAPPINGS = "role.mappings"; // inline text fallback
    private static final String CONF_ROLE_MAPPINGS_FILE = "role.mappings.file";
    private static final String CONF_ATTRIBUTE_NAME = "attribute.name";
    private static final String CONF_ATTRIBUTE_FORMAT = "attribute.format";
    private static final String DEFAULT_ATTRIBUTE_NAME = "groups";
    private static final String NESTED_ATTRIBUTE_FORMAT = "nested";

    @Override
    public String getDisplayCategory() {
        return AttributeStatementHelper.ATTRIBUTE_STATEMENT_CATEGORY;
    }

    @Override
    public String getDisplayType() {
        return "Group Mapping Mapper";
    }

    @Override
    public String getHelpText() {
        return "Maps user groups to other groups based on provided mappings. "
             + "Preferred: point to a JSON file via 'role.mappings.file' with format "
             + "{\"GroupMapping\":[{\"src\":\"GROUPX\",\"dst\":[\"GROUPA\",\"GROUPB\"]}]}. "
             + "Fallback: paste mappings as lines: LEFT_GROUP:RIGHT_A,RIGHT_B";
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        ProviderConfigurationBuilder b = ProviderConfigurationBuilder.create();

        // NEW: file-based mappings
        b.property()
            .name(CONF_ROLE_MAPPINGS_FILE)
            .label("Role mappings file (JSON)")
            .helpText("Absolute path to a JSON file like: {\"GroupMapping\":[{\"src\":\"GROUPX\",\"dst\":[\"GROUPA\",\"GROUPB\"]}]}")
            .type(ProviderConfigProperty.STRING_TYPE)
            .add();

        // Legacy / fallback text-based mappings
        b.property()
            .name(CONF_ROLE_MAPPINGS)
            .label("Role mappings (inline fallback)")
            .helpText("Fallback if no file is provided or file cannot be read.\n"
                    + "Format (one per line): ROLEX:ROLE_A,ROLE_B")
            .type(ProviderConfigProperty.TEXT_TYPE)
            .add();

        b.property()
            .name(CONF_ATTRIBUTE_NAME)
            .label("SAML attribute name")
            .helpText("Name of the SAML Attribute to emit (default: " + DEFAULT_ATTRIBUTE_NAME + ")")
            .type(ProviderConfigProperty.STRING_TYPE)
            .add();

        b.property()
            .name(CONF_ATTRIBUTE_FORMAT)
            .label("SAML attribute format")
            .helpText("Use 'nested' for one attribute with many values, or 'flat' for many attributes with one value.")
            .type(ProviderConfigProperty.LIST_TYPE)
            .options(List.of(NESTED_ATTRIBUTE_FORMAT, "flat"))
            .add();

        return b.build();
    }

    @Override
    public void transformAttributeStatement(AttributeStatementType attributeStatement,
                                            ProtocolMapperModel mappingModel,
                                            KeycloakSession session,
                                            UserSessionModel userSession,
                                            AuthenticatedClientSessionModel clientSession) {
        UserModel user = userSession.getUser();

        // 1) Load mappings (file first, fallback to inline text)
        Map<String, List<String>> mappings = Collections.emptyMap();
        if (mappingModel.getConfig() != null) {
            String mappingsFile = mappingModel.getConfig().get(CONF_ROLE_MAPPINGS_FILE);
            mappings = loadRoleMappingsFromFile(mappingsFile);

            if (mappings.isEmpty()) {
                String mappingsText = mappingModel.getConfig().get(CONF_ROLE_MAPPINGS);
                mappings = parseRoleMappings(mappingsText);
            }
        }

        if (mappings.isEmpty()) {
            LOG.debug("No role mappings configured (file or inline). Using identity group mapping.");
        }

        // 2) Gather user groups
        Set<String> userGroupNames = user.getGroupsStream()
            .map(GroupModel::getName)
            .collect(Collectors.toSet());

        // 3) Map groups
        Set<String> mappedRoles = new LinkedHashSet<>();
        for (String groupName : userGroupNames) {
            List<String> rhs = mappings.get(groupName);
            if (rhs != null && !rhs.isEmpty()) {
                mappedRoles.addAll(rhs);
            } else {
                mappedRoles.add(groupName);
            }
        }

        // 4) Emit as a SAML Attribute
        String attributeName = Optional.ofNullable(mappingModel.getConfig())
                .map(cfg -> cfg.get(CONF_ATTRIBUTE_NAME))
                .filter(s -> s != null && !s.trim().isEmpty())
                .orElse(DEFAULT_ATTRIBUTE_NAME);
        String attributeFormat = Optional.ofNullable(mappingModel.getConfig())
                .map(cfg -> cfg.get(CONF_ATTRIBUTE_FORMAT))
                .filter(s -> s != null && !s.trim().isEmpty())
                .orElse(NESTED_ATTRIBUTE_FORMAT);


        if (NESTED_ATTRIBUTE_FORMAT.equals(attributeFormat)) {
            AttributeType attr = new AttributeType(attributeName);
            attr.setNameFormat("urn:oasis:names:tc:SAML:2.0:attrname-format:basic");
            for (String value : mappedRoles) {
                attr.addAttributeValue(value);
            }
            attributeStatement.addAttribute(new AttributeStatementType.ASTChoiceType(attr));
        } else {
            for (String value : mappedRoles) {
                AttributeType attr = new AttributeType(attributeName);
                attr.setNameFormat("urn:oasis:names:tc:SAML:2.0:attrname-format:basic");
                attr.addAttributeValue(value);
                attributeStatement.addAttribute(new AttributeStatementType.ASTChoiceType(attr));
            }
        }
    }

    private Map<String, List<String>> parseRoleMappings(String text) {
        Map<String, List<String>> map = new HashMap<>();
        if (text == null || text.trim().isEmpty()) {
            return map;
        }

        String[] lines = text.split("\\r?\\n");
        for (String rawLine : lines) {
            String line = rawLine.trim();
            if (line.isEmpty() || line.startsWith("#")) {
                continue; // skip empty/comments
            }

            int colon = line.indexOf(':');
            if (colon <= 0 || colon == line.length() - 1) {
                LOG.warnf("Skipping invalid mapping line: '%s' (expected LEFT:RIGHT1,RIGHT2)", line);
                continue;
            }

            String left = line.substring(0, colon).trim();
            String right = line.substring(colon + 1).trim();
            if (left.isEmpty() || right.isEmpty()) {
                LOG.warnf("Skipping invalid mapping line: '%s' (empty side)", line);
                continue;
            }

            List<String> rights = Arrays.stream(right.split(","))
                    .map(String::trim)
                    .filter(s -> !s.isEmpty())
                    .distinct()
                    .collect(Collectors.toList());

            if (rights.isEmpty()) {
                LOG.warnf("Skipping mapping with no right-side roles: '%s'", line);
                continue;
            }

            map.put(left, rights);
        }
        return map;
    }

    /**
     * Loads mappings from a JSON file:
     * {
     *   "GroupMapping": [
     *     { "src": "GROUPX", "dst": ["GROUPA","GROUPB"] }
     *   ]
     * }
     */
    private Map<String, List<String>> loadRoleMappingsFromFile(String path) {
        Map<String, List<String>> map = new HashMap<>();
        if (path == null || path.trim().isEmpty()) {
            return map;
        }

        File f = new File(path.trim());
        if (!f.exists() || !f.isFile()) {
            LOG.warnf("Role mappings file does not exist or is not a file: %s", path);
            return map;
        }

        ObjectMapper om = new ObjectMapper();
        try {
            GroupMappingRoot root = om.readValue(f, GroupMappingRoot.class);
            if (root == null || root.GroupMapping == null) {
                LOG.warnf("Role mappings file has no 'GroupMapping' array: %s", path);
                return map;
            }
            for (GroupMappingEntry e : root.GroupMapping) {
                if (e == null) continue;
                String src = safeTrim(e.src);
                List<String> dst = e.dst != null
                        ? e.dst.stream().filter(Objects::nonNull).map(String::trim).filter(s -> !s.isEmpty()).distinct().collect(Collectors.toList())
                        : Collections.emptyList();
                if (src == null || src.isEmpty() || dst.isEmpty()) {
                    LOG.warnf("Skipping invalid GroupMapping entry in %s: src=%s, dst=%s", path, e != null ? e.src : null, e != null ? e.dst : null);
                    continue;
                }
                map.put(src, dst);
            }
        } catch (IOException ex) {
            LOG.errorf(ex, "Failed to load role mappings from file: %s", path);
            return Collections.emptyMap();
        }
        return map;
    }

    private static String safeTrim(String s) {
        return s == null ? null : s.trim();
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class GroupMappingRoot {
        public List<GroupMappingEntry> GroupMapping;
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class GroupMappingEntry {
        public String src;
        public List<String> dst;
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }
}