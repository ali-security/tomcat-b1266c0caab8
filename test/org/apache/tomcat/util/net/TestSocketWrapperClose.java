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
package org.apache.tomcat.util.net;

import java.io.IOException;
import java.lang.reflect.Field;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.Assert;
import org.junit.Test;

import org.apache.tomcat.util.collections.SynchronizedStack;
import org.apache.tomcat.util.net.AbstractEndpoint.Handler;

/**
 * Regression tests for CVE-2022-25762.
 * <p>
 * When a connection closes, the NIO / NIO2 channel it used is returned to a
 * cache and re-used for a new connection. If the application continued to use
 * the socket wrapper of the closed connection (e.g. sending a WebSocket message
 * concurrently with the WebSocket connection closing) it could read from or
 * write to the connection that re-used the channel, and the error handling
 * that followed could return the channel to the cache a second time so that two
 * new connections used the same channel concurrently.
 * <p>
 * These tests check that closing a socket wrapper is only performed once, that
 * it returns the channel to the cache exactly once and that, once closed, the
 * socket wrapper no longer references the channel (or its buffers) so a late
 * read or write can't reach the connection re-using the channel. The channels
 * used are not backed by a real network connection.
 */
public class TestSocketWrapperClose {

    private static final byte[] DATA_FOR_CLOSED_CONNECTION =
            "Data for the closed connection".getBytes(StandardCharsets.ISO_8859_1);

    private static final byte[] DATA_OF_NEW_CONNECTION =
            "Data of the connection re-using the channel".getBytes(StandardCharsets.ISO_8859_1);


    @Test
    public void testNioCloseReturnsChannelToCacheOnce() throws Exception {
        NioEndpoint endpoint = new NioEndpoint();
        TesterHandler<NioChannel> handler = new TesterHandler<>();
        endpoint.setHandler(handler);
        SynchronizedStack<NioChannel> cache = new SynchronizedStack<>();
        setChannelCache(NioEndpoint.class, endpoint, cache);
        endpoint.running = true;

        TesterNioChannel channel = new TesterNioChannel();
        NioEndpoint.NioSocketWrapper wrapper = new NioEndpoint.NioSocketWrapper(channel, endpoint);

        // The connection is closed by more than one code path
        wrapper.close();
        wrapper.close();

        Assert.assertTrue(wrapper.isClosed());
        Assert.assertEquals(1, handler.getReleaseCount());
        Assert.assertEquals(1, channel.getCloseCount());

        Assert.assertSame(channel, cache.pop());
        Assert.assertNull("The channel was returned to the cache more than once", cache.pop());
    }


    @Test
    public void testNioConcurrentCloseReturnsChannelToCacheOnce() throws Exception {
        NioEndpoint endpoint = new NioEndpoint();
        TesterHandler<NioChannel> handler = new TesterHandler<>();
        endpoint.setHandler(handler);
        SynchronizedStack<NioChannel> cache = new SynchronizedStack<>();
        setChannelCache(NioEndpoint.class, endpoint, cache);
        endpoint.running = true;

        for (int i = 0; i < 100; i++) {
            TesterNioChannel channel = new TesterNioChannel();
            final NioEndpoint.NioSocketWrapper wrapper =
                    new NioEndpoint.NioSocketWrapper(channel, endpoint);
            closeConcurrently(wrapper, 4);
            Assert.assertEquals(1, channel.getCloseCount());
            Assert.assertSame(channel, cache.pop());
            Assert.assertNull("The channel was returned to the cache more than once", cache.pop());
        }
        Assert.assertEquals(100, handler.getReleaseCount());
    }


    @Test
    public void testNioClosedWrapperCannotReachReusedChannel() throws Exception {
        NioEndpoint endpoint = new NioEndpoint();
        endpoint.setHandler(new TesterHandler<NioChannel>());
        SynchronizedStack<NioChannel> cache = new SynchronizedStack<>();
        setChannelCache(NioEndpoint.class, endpoint, cache);
        endpoint.running = true;

        TesterNioChannel channel = new TesterNioChannel();
        NioEndpoint.NioSocketWrapper wrapper = new NioEndpoint.NioSocketWrapper(channel, endpoint);

        wrapper.close();

        // The wrapper no longer references the channel or its buffers
        Assert.assertNotSame(channel, wrapper.getSocket());
        Assert.assertTrue(wrapper.getSocket() instanceof NioChannel.ClosedNioChannel);
        Assert.assertNotSame(channel.getBufHandler(), wrapper.getSocketBufferHandler());

        // The cached channel is re-used for a new connection
        Assert.assertSame(channel, cache.pop());
        channel.reuse();

        // A late write via the closed wrapper (e.g. a WebSocket message sent
        // concurrently with the WebSocket connection closing) must fail rather
        // than send the data to the new connection
        try {
            wrapper.write(false, ByteBuffer.wrap(DATA_FOR_CLOSED_CONNECTION));
            wrapper.flush(false);
            Assert.fail("Writing to a closed connection should fail");
        } catch (IOException expected) {
            // Expected
        }
        try {
            wrapper.write(true, ByteBuffer.wrap(DATA_FOR_CLOSED_CONNECTION));
            wrapper.flush(true);
            Assert.fail("Writing to a closed connection should fail");
        } catch (IOException expected) {
            // Expected
        }
        Assert.assertEquals("Data was written to the connection re-using the channel",
                0, channel.getBytesWritten());

        // A late read via the closed wrapper must not return the new
        // connection's data
        ByteBuffer to = ByteBuffer.allocate(DATA_OF_NEW_CONNECTION.length);
        try {
            int read = wrapper.read(false, to);
            Assert.assertTrue(read <= 0);
        } catch (IOException expected) {
            // Expected
        }
        Assert.assertEquals(0, to.position());
        Assert.assertEquals("Data was read from the connection re-using the channel",
                0, channel.getBytesRead());
    }


    @Test
    public void testNio2CloseReturnsChannelToCacheOnce() throws Exception {
        Nio2Endpoint endpoint = new Nio2Endpoint();
        TesterHandler<Nio2Channel> handler = new TesterHandler<>();
        endpoint.setHandler(handler);
        SynchronizedStack<Nio2Channel> cache = new SynchronizedStack<>();
        setChannelCache(Nio2Endpoint.class, endpoint, cache);
        endpoint.running = true;

        TesterNio2Channel channel = new TesterNio2Channel();
        Nio2Endpoint.Nio2SocketWrapper wrapper = new Nio2Endpoint.Nio2SocketWrapper(channel, endpoint);

        // The connection is closed by more than one code path
        wrapper.close();
        wrapper.close();

        Assert.assertTrue(wrapper.isClosed());
        Assert.assertEquals(1, handler.getReleaseCount());
        Assert.assertEquals(1, channel.getCloseCount());

        Assert.assertSame(channel, cache.pop());
        Assert.assertNull("The channel was returned to the cache more than once", cache.pop());
    }


    @Test
    public void testNio2ConcurrentCloseReturnsChannelToCacheOnce() throws Exception {
        Nio2Endpoint endpoint = new Nio2Endpoint();
        TesterHandler<Nio2Channel> handler = new TesterHandler<>();
        endpoint.setHandler(handler);
        SynchronizedStack<Nio2Channel> cache = new SynchronizedStack<>();
        setChannelCache(Nio2Endpoint.class, endpoint, cache);
        endpoint.running = true;

        for (int i = 0; i < 100; i++) {
            TesterNio2Channel channel = new TesterNio2Channel();
            final Nio2Endpoint.Nio2SocketWrapper wrapper =
                    new Nio2Endpoint.Nio2SocketWrapper(channel, endpoint);
            closeConcurrently(wrapper, 4);
            Assert.assertEquals(1, channel.getCloseCount());
            Assert.assertSame(channel, cache.pop());
            Assert.assertNull("The channel was returned to the cache more than once", cache.pop());
        }
        Assert.assertEquals(100, handler.getReleaseCount());
    }


    @Test
    public void testNio2ClosedWrapperCannotReachReusedChannel() throws Exception {
        Nio2Endpoint endpoint = new Nio2Endpoint();
        endpoint.setHandler(new TesterHandler<Nio2Channel>());
        SynchronizedStack<Nio2Channel> cache = new SynchronizedStack<>();
        setChannelCache(Nio2Endpoint.class, endpoint, cache);
        endpoint.running = true;

        TesterNio2Channel channel = new TesterNio2Channel();
        Nio2Endpoint.Nio2SocketWrapper wrapper = new Nio2Endpoint.Nio2SocketWrapper(channel, endpoint);

        wrapper.close();

        // The wrapper no longer references the channel or its buffers
        Assert.assertNotSame(channel, wrapper.getSocket());
        Assert.assertTrue(wrapper.getSocket() instanceof Nio2Channel.ClosedNio2Channel);
        Assert.assertNotSame(channel.getBufHandler(), wrapper.getSocketBufferHandler());

        // The cached channel is re-used for a new connection
        Assert.assertSame(channel, cache.pop());
        channel.reuse();

        // A late blocking write via the closed wrapper must fail rather than
        // send the data to the new connection
        try {
            wrapper.write(true, ByteBuffer.wrap(DATA_FOR_CLOSED_CONNECTION));
            wrapper.flush(true);
            Assert.fail("Writing to a closed connection should fail");
        } catch (IOException expected) {
            // Expected
        }
        Assert.assertEquals("Data was written to the connection re-using the channel",
                0, channel.getBytesWritten());
    }


    private static void closeConcurrently(final SocketWrapperBase<?> wrapper, int threadCount)
            throws InterruptedException {
        final CountDownLatch start = new CountDownLatch(1);
        Thread[] threads = new Thread[threadCount];
        for (int i = 0; i < threadCount; i++) {
            threads[i] = new Thread(new Runnable() {
                @Override
                public void run() {
                    try {
                        start.await();
                        wrapper.close();
                    } catch (Exception e) {
                        // Ignore
                    }
                }
            });
            threads[i].start();
        }
        start.countDown();
        for (Thread thread : threads) {
            thread.join(TimeUnit.SECONDS.toMillis(10));
        }
    }


    private static <S> void setChannelCache(Class<?> endpointClass, AbstractEndpoint<S,?> endpoint,
            SynchronizedStack<S> cache) throws Exception {
        Field field = endpointClass.getDeclaredField("nioChannels");
        field.setAccessible(true);
        field.set(endpoint, cache);
    }


    private static class TesterHandler<S> implements Handler<S> {

        private final AtomicInteger releaseCount = new AtomicInteger();

        int getReleaseCount() {
            return releaseCount.get();
        }

        @Override
        public SocketState process(SocketWrapperBase<S> socket, SocketEvent status) {
            return SocketState.CLOSED;
        }

        @Override
        public Object getGlobal() {
            return null;
        }

        @Override
        public Set<S> getOpenSockets() {
            return Collections.emptySet();
        }

        @Override
        public void release(SocketWrapperBase<S> socketWrapper) {
            releaseCount.incrementAndGet();
        }

        @Override
        public void pause() {
            // NO-OP
        }

        @Override
        public void recycle() {
            // NO-OP
        }
    }


    /**
     * A {@link NioChannel} that is not backed by a real network connection. It
     * records the data written to it and returns data of a "new connection"
     * when it is read from.
     */
    private static class TesterNioChannel extends NioChannel {

        private volatile boolean open = true;
        private final AtomicInteger closeCount = new AtomicInteger();
        private final AtomicInteger bytesWritten = new AtomicInteger();
        private final AtomicInteger bytesRead = new AtomicInteger();

        TesterNioChannel() {
            super(null, new SocketBufferHandler(1024, 1024, false));
        }

        void reuse() throws IOException {
            reset();
            open = true;
        }

        int getCloseCount() {
            return closeCount.get();
        }

        int getBytesWritten() {
            return bytesWritten.get();
        }

        int getBytesRead() {
            return bytesRead.get();
        }

        @Override
        public boolean isOpen() {
            return open;
        }

        @Override
        public void close() {
            open = false;
            closeCount.incrementAndGet();
        }

        @Override
        public int write(ByteBuffer src) {
            int written = src.remaining();
            src.position(src.limit());
            bytesWritten.addAndGet(written);
            return written;
        }

        @Override
        public long write(ByteBuffer[] srcs, int offset, int length) {
            long written = 0;
            for (int i = offset; i < offset + length; i++) {
                written += write(srcs[i]);
            }
            return written;
        }

        @Override
        public int read(ByteBuffer dst) {
            int read = Math.min(dst.remaining(), DATA_OF_NEW_CONNECTION.length);
            dst.put(DATA_OF_NEW_CONNECTION, 0, read);
            bytesRead.addAndGet(read);
            return read;
        }

        @Override
        public long read(ByteBuffer[] dsts, int offset, int length) {
            long read = 0;
            for (int i = offset; i < offset + length; i++) {
                read += read(dsts[i]);
            }
            return read;
        }

        @Override
        public String toString() {
            return "TesterNioChannel@" + Integer.toHexString(System.identityHashCode(this));
        }
    }


    /**
     * A {@link Nio2Channel} that is not backed by a real network connection.
     * It records the data written to it.
     */
    private static class TesterNio2Channel extends Nio2Channel {

        private volatile boolean open = true;
        private final AtomicInteger closeCount = new AtomicInteger();
        private final AtomicInteger bytesWritten = new AtomicInteger();

        TesterNio2Channel() {
            super(new SocketBufferHandler(1024, 1024, false));
        }

        void reuse() {
            bufHandler.reset();
            open = true;
        }

        int getCloseCount() {
            return closeCount.get();
        }

        int getBytesWritten() {
            return bytesWritten.get();
        }

        @Override
        public boolean isOpen() {
            return open;
        }

        @Override
        public void close() {
            open = false;
            closeCount.incrementAndGet();
        }

        @Override
        public Future<Integer> write(ByteBuffer src) {
            int written = src.remaining();
            src.position(src.limit());
            bytesWritten.addAndGet(written);
            return CompletableFuture.completedFuture(Integer.valueOf(written));
        }

        @Override
        public String toString() {
            return "TesterNio2Channel@" + Integer.toHexString(System.identityHashCode(this));
        }
    }
}
