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

import java.util.*;
import java.util.stream.Collectors;

public class GroupNameTransformMapper extends AbstractSAMLProtocolMapper implements SAMLAttributeStatementMapper {

    private static final Logger LOG = Logger.getLogger(GroupNameTransformMapper.class);

    public static final String PROVIDER_ID = "saml-role-mapping-mapper";
    private static final String CONF_ROLE_MAPPINGS = "role.mappings";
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
        return "Maps user groups to other groups based on provied mappings. "
             + "Format (one per line): LEFT_GROUP:RIGHT_GROUP_1,RIGHT_GROUP_2";
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        ProviderConfigurationBuilder b = ProviderConfigurationBuilder.create();

        b.property()
            .name(CONF_ROLE_MAPPINGS)
            .label("Role mappings")
            .helpText("Paste mappings in the form:\nROLEX:ROLE_A,ROLE_B\nROLEY:ROLE_A,ROLE_C")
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
        .helpText("Use nested for one attribute with many values and flat for many attributes with one value.")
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

        // 1) Parse mappings from config
        String mappingsText = mappingModel.getConfig() != null ? mappingModel.getConfig().get(CONF_ROLE_MAPPINGS) : null;
        Map<String, List<String>> mappings = parseRoleMappings(mappingsText);

        // 2) Gather user groups
        Set<String> userGroupNames = user.getGroupsStream()
            .map(GroupModel::getName)
            .collect(Collectors.toSet());

        // 3) For each user group that appears on the left side, collect mapped groups (right side) or else add the original group
        Set<String> mappedRoles = new LinkedHashSet<>();
        for (String groupName : userGroupNames) {
            List<String> rhs = mappings.get(groupName);
            if (rhs != null) {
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

        if (attributeFormat == NESTED_ATTRIBUTE_FORMAT) {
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

    @Override
    public String getId() {
        return PROVIDER_ID;
    }
}