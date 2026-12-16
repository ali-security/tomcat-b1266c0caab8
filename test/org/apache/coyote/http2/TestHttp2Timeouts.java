/*
 *  Licensed to the Apache Software Foundation (ASF) under one or more
 *  contributor license agreements.  See the NOTICE file distributed with
 *  this work for additional information regarding copyright ownership.
 *  The ASF licenses this file to You under the Apache License, Version 2.0
 *  (the "License"); you may not use this file except in compliance with
 *  the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package org.apache.coyote.http2;

import java.io.IOException;
import java.net.SocketTimeoutException;

import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;

public class TestHttp2Timeouts extends Http2TestBase {

    @Override
    @Before
    public void http2Connect() throws Exception {
        super.http2Connect();
    }


    /*
     * Simple request won't fill buffer so timeout will occur in Tomcat internal
     * code during response completion.
     */
    @Test
    public void testClientWithEmptyWindow() throws Exception {
        sendSettings(0, false, new SettingValue(Setting.INITIAL_WINDOW_SIZE.getId(), 0));
        sendSimpleGetRequest(3);

        // Settings
        parser.readFrame(false);
        // Headers
        parser.readFrame(false);

        output.clearTrace();

        parser.readFrame(false);
        Assert.assertEquals("3-RST-[11]\n", output.getTrace());
    }


    /*
     * Large request will fill buffer so timeout will occur in application code
     * during response write (when Tomcat commits the response and flushes the
     * buffer as a result of the buffer filling).
     */
    @Test
    public void testClientWithEmptyWindowLargeResponse() throws Exception {
        sendSettings(0, false, new SettingValue(Setting.INITIAL_WINDOW_SIZE.getId(), 0));
        sendLargeGetRequest(3);

        // Settings
        parser.readFrame(false);
        // Headers
        parser.readFrame(false);

        output.clearTrace();

        parser.readFrame(false);
        Assert.assertEquals("3-RST-[11]\n", output.getTrace());
    }


    /*
     * Large response with a stream flow control window that is large enough
     * for the whole response but a connection flow control window that is not.
     * The client never increases the connection window so the write has to
     * time out, closing the connection, rather than blocking the container
     * thread indefinitely while it waits for a connection window allocation
     * that is never going to happen.
     */
    @Test
    public void testClientWithEmptyConnectionWindowLargeResponse() throws Exception {
        // Stream window larger than the response. The connection window is
        // left at the default which is smaller than the response.
        sendSettings(0, false, new SettingValue(Setting.INITIAL_WINDOW_SIZE.getId(), 1024 * 1024));
        sendLargeGetRequest(3);

        output.clearTrace();

        long start = System.nanoTime();
        IOException ioe = null;
        try {
            while (true) {
                parser.readFrame(true);
            }
        } catch (IOException e) {
            ioe = e;
        }
        long durationMillis = (System.nanoTime() - start) / 1000000;

        // The client socket uses a 30s read timeout. If the server blocks
        // waiting for a connection window allocation the client read times out
        // rather than seeing the connection closed by the server.
        Assert.assertFalse("Server did not close the connection after " + durationMillis + "ms",
                ioe instanceof SocketTimeoutException);
        Assert.assertTrue("Connection closed after " + durationMillis + "ms", durationMillis < 20000);
        // Only part of the response could have been written
        Assert.assertTrue(output.getBytesRead() > 0);
        Assert.assertTrue(output.getBytesRead() < 128 * 1024 * 2);
        Assert.assertFalse(output.getTrace(), output.getTrace().contains("3-EndOfStream"));
    }


    /*
     * Timeout with app reading request body directly.
     */
    @Test
    public void testClientPostsNoBody() throws Exception {
        sendSimplePostRequest(3,  null,  false);

        // Headers
        parser.readFrame(false);
        output.clearTrace();

        parser.readFrame(false);

        Assert.assertEquals("3-RST-[11]\n", output.getTrace());
    }


    /*
     * Timeout with app processing parameters.
     */
    @Test
    public void testClientPostsNoParameters() throws Exception {
        sendParameterPostRequest(3, null, null, 10, false);

        // Headers
        parser.readFrame(false);
        output.clearTrace();

        parser.readFrame(false);

        Assert.assertEquals("3-RST-[11]\n", output.getTrace());
    }
}
