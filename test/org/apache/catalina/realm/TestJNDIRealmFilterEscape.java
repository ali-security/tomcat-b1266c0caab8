/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.catalina.realm;

import java.lang.reflect.Field;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.security.Principal;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

import javax.naming.NamingEnumeration;
import javax.naming.NamingException;
import javax.naming.directory.Attribute;
import javax.naming.directory.Attributes;
import javax.naming.directory.BasicAttributes;
import javax.naming.directory.DirContext;
import javax.naming.directory.SearchResult;

import org.junit.Assert;
import org.junit.Test;

import org.apache.naming.NameParserImpl;
import org.apache.tomcat.unittest.TesterContext;

/**
 * CVE-2021-30640. User provided values (the user name, the user role ID and
 * the names of the roles found in the directory) must be escaped before they
 * are inserted into an LDAP search filter or a distinguished name. Otherwise a
 * variation of a valid user name (e.g. one using the {@code *} wildcard) can
 * be used to authenticate as that user, or to obtain roles that the user does
 * not have.
 * <p>
 * These tests use a minimal in-memory stand-in for the directory that
 * evaluates simple {@code (attribute=value)} filters, including the
 * {@code *} wildcard and {@code \xx} escapes, as an LDAP server does.
 */
public class TestJNDIRealmFilterEscape {

    private static final String USER_BASE = "ou=people,dc=example,dc=com";


    @Test
    public void testUserSearchFilterIsEscaped() throws Exception {
        TesterDirectory directory = new TesterDirectory();
        directory.addEntry("cn=test", "cn", "test", "userPassword", "test");

        JNDIRealm realm = buildRealm(directory);
        realm.setUserBase(USER_BASE);
        realm.setUserSearch("(cn={0})");
        realm.setUserPassword("userPassword");

        // The genuine user is able to authenticate
        Principal p = realm.authenticate("test", "test");
        Assert.assertNotNull(p);
        Assert.assertEquals("test", p.getName());
        Assert.assertEquals("(cn=test)", directory.getLastFilter());

        // A filter variation of the user name must not authenticate as that
        // user
        Assert.assertNull(realm.authenticate("*est", "test"));
        Assert.assertEquals("(cn=\\2aest)", directory.getLastFilter());
        Assert.assertNull(realm.authenticate("t*", "test"));
        Assert.assertEquals("(cn=t\\2a)", directory.getLastFilter());
        Assert.assertNull(realm.authenticate("*", "test"));
        Assert.assertEquals("(cn=\\2a)", directory.getLastFilter());
        Assert.assertNull(realm.authenticate("test)(cn=*", "test"));
        Assert.assertEquals("(cn=test\\29\\28cn=\\2a)", directory.getLastFilter());
    }


    @Test
    public void testUserPatternDnIsEscaped() throws Exception {
        JNDIRealm realm = new JNDIRealm();
        realm.setUserPattern("cn={0}," + USER_BASE);

        // No attributes are requested so the directory is not used
        JNDIRealm.User user =
                realm.getUserByPattern(null, "admin,ou=admins", "secret", new String[0], 0);
        Assert.assertNotNull(user);
        Assert.assertEquals("admin,ou=admins", user.getUserName());
        // The user name must not be able to add RDNs to the DN
        Assert.assertEquals("cn=admin\\2Cou=admins," + USER_BASE, user.getDN());

        user = realm.getUserByPattern(null, "#a+b=c<d>;e\"f\\g ", "secret", new String[0], 0);
        Assert.assertEquals("cn=\\23a\\2Bb=c\\3Cd\\3E\\3Be\\22f\\5Cg\\20," + USER_BASE, user.getDN());
    }


    @Test
    public void testRoleSearchUserNameIsEscaped() throws Exception {
        TesterDirectory directory = new TesterDirectory();
        directory.addEntry("cn=admins", "cn", "admins", "member", "cn=admin," + USER_BASE);
        directory.addEntry("cn=users", "cn", "users", "member", "cn=*," + USER_BASE);

        JNDIRealm realm = buildRealm(directory);
        realm.setRoleName("cn");
        realm.setRoleSearch("(member=cn={1}," + USER_BASE + ")");

        // A user whose name is the wildcard must only be given the roles of
        // the entry that literally has that name
        JNDIRealm.User user = new JNDIRealm.User("*", "cn=\\2A," + USER_BASE, null, null, null);
        List<String> roles = realm.getRoles(directory.getDirContext(), user);
        Assert.assertEquals("(member=cn=\\2a," + USER_BASE + ")", directory.getLastFilter());
        Assert.assertEquals(asSet("users"), new HashSet<>(roles));
    }


    @Test
    public void testRoleSearchUserRoleIdIsEscaped() throws Exception {
        TesterDirectory directory = new TesterDirectory();
        directory.addEntry("cn=admins", "cn", "admins", "memberUid", "admin");
        directory.addEntry("cn=users", "cn", "users", "memberUid", "user");

        JNDIRealm realm = buildRealm(directory);
        realm.setRoleName("cn");
        realm.setRoleSearch("(memberUid={2})");

        JNDIRealm.User user = new JNDIRealm.User("user", "cn=user," + USER_BASE, null, null, "*");
        List<String> roles = realm.getRoles(directory.getDirContext(), user);
        Assert.assertEquals("(memberUid=\\2a)", directory.getLastFilter());
        Assert.assertTrue(roles.toString(), roles.isEmpty());
    }


    @Test
    public void testNestedRoleSearchRoleNameIsEscaped() throws Exception {
        TesterDirectory directory = new TesterDirectory();
        // A role the user has whose name contains the wildcard
        directory.addEntry("cn=g*", "cn", "g*", "member", "bob");
        // A role the user does not have
        directory.addEntry("cn=gadmins", "cn", "gadmins", "member", "gx");

        JNDIRealm realm = buildRealm(directory);
        realm.setRoleName("cn");
        realm.setRoleSearch("(member={1})");
        realm.setRoleNested(true);

        JNDIRealm.User user = new JNDIRealm.User("bob", "cn=bob," + USER_BASE, null, null, null);
        List<String> roles = realm.getRoles(directory.getDirContext(), user);
        Assert.assertEquals("(member=g\\2a)", directory.getLastFilter());
        Assert.assertEquals(asSet("g*"), new HashSet<>(roles));
    }


    private static Set<String> asSet(String... values) {
        Set<String> result = new HashSet<>();
        for (String value : values) {
            result.add(value);
        }
        return result;
    }


    private static JNDIRealm buildRealm(TesterDirectory directory) throws Exception {
        JNDIRealm realm = new JNDIRealm();
        realm.setContainer(new TesterContext());

        Field field = JNDIRealm.class.getDeclaredField("context");
        field.setAccessible(true);
        field.set(realm, directory.getDirContext());

        realm.start();

        return realm;
    }


    /*
     * Minimal stand-in for an LDAP directory. Entries are all held under the
     * search base and searches only support simple (attribute=value) filters.
     */
    private static class TesterDirectory implements InvocationHandler {

        private final List<SearchResult> entries = new ArrayList<>();
        private final DirContext dirContext = (DirContext) Proxy.newProxyInstance(
                TestJNDIRealmFilterEscape.class.getClassLoader(), new Class<?>[] { DirContext.class },
                this);
        private volatile String lastFilter = null;

        void addEntry(String rdn, String... attributeNamesAndValues) {
            Attributes attributes = new BasicAttributes(true);
            for (int i = 0; i < attributeNamesAndValues.length; i += 2) {
                attributes.put(attributeNamesAndValues[i], attributeNamesAndValues[i + 1]);
            }
            entries.add(new SearchResult(rdn, null, attributes, true));
        }

        DirContext getDirContext() {
            return dirContext;
        }

        String getLastFilter() {
            return lastFilter;
        }

        @Override
        public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
            switch (method.getName()) {
                case "search":
                    if (args.length == 3 && args[1] instanceof String) {
                        return search((String) args[1]);
                    }
                    break;
                case "getNameParser":
                    return new NameParserImpl();
                case "getNameInNamespace":
                    return "";
                case "close":
                    return null;
                case "hashCode":
                    return Integer.valueOf(System.identityHashCode(proxy));
                case "equals":
                    return Boolean.valueOf(proxy == args[0]);
                case "toString":
                    return TesterDirectory.class.getSimpleName();
                default:
                    break;
            }
            throw new UnsupportedOperationException(method.toString());
        }

        private NamingEnumeration<SearchResult> search(String filter) throws NamingException {
            lastFilter = filter;

            if (!filter.startsWith("(") || !filter.endsWith(")") || filter.indexOf('=') == -1) {
                throw new UnsupportedOperationException(filter);
            }
            String body = filter.substring(1, filter.length() - 1);
            int equals = body.indexOf('=');
            String attributeName = body.substring(0, equals);
            Pattern pattern = toPattern(body.substring(equals + 1));

            List<SearchResult> matches = new ArrayList<>();
            for (SearchResult entry : entries) {
                Attribute attribute = entry.getAttributes().get(attributeName);
                if (attribute == null) {
                    continue;
                }
                NamingEnumeration<?> values = attribute.getAll();
                while (values.hasMore()) {
                    if (pattern.matcher(values.next().toString()).matches()) {
                        matches.add(entry);
                        break;
                    }
                }
            }
            return new TesterNamingEnumeration(matches);
        }

        /*
         * As per RFC 4515, '*' is a wildcard in a filter value and '\xx' is the
         * hex escape for any character (including '*').
         */
        private static Pattern toPattern(String filterValue) {
            StringBuilder regex = new StringBuilder();
            StringBuilder literal = new StringBuilder();
            int i = 0;
            while (i < filterValue.length()) {
                char c = filterValue.charAt(i);
                if (c == '*') {
                    if (literal.length() > 0) {
                        regex.append(Pattern.quote(literal.toString()));
                        literal.setLength(0);
                    }
                    regex.append(".*");
                    i++;
                } else if (c == '\\' && i + 3 <= filterValue.length()) {
                    literal.append((char) Integer.parseInt(filterValue.substring(i + 1, i + 3), 16));
                    i += 3;
                } else {
                    literal.append(c);
                    i++;
                }
            }
            if (literal.length() > 0) {
                regex.append(Pattern.quote(literal.toString()));
            }
            return Pattern.compile(regex.toString(), Pattern.CASE_INSENSITIVE);
        }
    }


    private static class TesterNamingEnumeration implements NamingEnumeration<SearchResult> {

        private final Iterator<SearchResult> iterator;

        TesterNamingEnumeration(List<SearchResult> results) {
            iterator = results.iterator();
        }

        @Override
        public boolean hasMoreElements() {
            return iterator.hasNext();
        }

        @Override
        public SearchResult nextElement() {
            return iterator.next();
        }

        @Override
        public SearchResult next() {
            return iterator.next();
        }

        @Override
        public boolean hasMore() {
            return iterator.hasNext();
        }

        @Override
        public void close() {
            // NO-OP
        }
    }
}
