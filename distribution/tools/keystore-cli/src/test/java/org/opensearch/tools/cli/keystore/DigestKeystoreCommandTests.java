/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

/*
 * Licensed to Elasticsearch under one or more contributor
 * license agreements. See the NOTICE file distributed with
 * this work for additional information regarding copyright
 * ownership. Elasticsearch licenses this file to you under
 * the Apache License, Version 2.0 (the "License"); you may
 * not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *    http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

/*
 * Modifications Copyright OpenSearch Contributors. See
 * GitHub history for details.
 */

package org.opensearch.tools.cli.keystore;

import org.opensearch.cli.Command;
import org.opensearch.cli.ExitCodes;
import org.opensearch.cli.UserException;
import org.opensearch.common.hash.MessageDigests;
import org.opensearch.env.Environment;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.Map;

import static org.hamcrest.Matchers.containsString;

public class DigestKeystoreCommandTests extends KeyStoreCommandTestCase {

    @Override
    protected Command newCommand() {
        return new DigestKeyStoreCommand() {
            @Override
            protected Environment createEnv(Map<String, String> settings) throws UserException {
                return env;
            }
        };
    }

    public void testMissing() throws Exception {
        UserException e = expectThrows(UserException.class, this::execute);
        assertEquals(ExitCodes.DATA_ERROR, e.exitCode);
        assertThat(e.getMessage(), containsString("keystore not found"));
    }

    public void testEmpty() throws Exception {
        String password = randomFrom("", "keystorepassword");
        createKeystore(password);
        terminal.addSecretInput(password);
        UserException e = expectThrows(UserException.class, () -> execute("foo"));
        assertEquals(ExitCodes.CONFIG, e.exitCode);
        assertThat(e.getMessage(), containsString("[foo] does not exist"));
    }

    public void testOne() throws Exception {
        String password = randomFrom("", "keystorepassword");

        String key1 = "foo";
        String value1 = "bar";

        createKeystore(password, key1, value1);
        terminal.addSecretInput(password);
        execute(key1);

        assertEquals(getSha256Digest(value1) + " " + key1 + "\n", terminal.getOutput());
    }

    public void testMultiple() throws Exception {
        String password = randomFrom("", "keystorepassword");

        String key1 = "foo";
        String value1 = "bar";

        String key2 = "baz";
        String value2 = "qux";

        createKeystore(password, key1, value1, key2, value2);
        terminal.addSecretInput(password);
        execute(key1, key2);

        assertEquals(getSha256Digest(value1) + " " + key1 + "\n" + getSha256Digest(value2) + " " + key2 + "\n", terminal.getOutput());
    }

    private static String getSha256Digest(String input) {
        byte[] bytes = input.getBytes(StandardCharsets.UTF_8);

        MessageDigest sha256 = MessageDigests.sha256();
        byte[] digest = sha256.digest(bytes);

        String hash = HexFormat.of().formatHex(digest);
        return hash;
    }
}
