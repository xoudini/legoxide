use parking_lot::RwLock;
use std::{collections::HashMap, sync::Arc, time::Duration};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    task::JoinHandle,
    time,
};
use tracing::{Instrument as _, debug_span, warn};

pub type Challenges<T> = Arc<RwLock<HashMap<String, T>>>;

const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

/// How many connections are served at once; later ones wait to be accepted. The listener is
/// public, so its peers must not be able to use up the process's file descriptors.
const MAX_CONNECTIONS: usize = 64;

/// How long one of them may take. A CA is done within milliseconds.
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(10);

/// A running solver listener; dropping the handle stops it.
#[derive(Debug)]
#[must_use = "dropping the handle stops the solver"]
pub struct SolverHandle(JoinHandle<()>);

impl SolverHandle {
    /// Stop the listener, returning once its port is free.
    pub async fn stop(mut self) {
        self.0.abort();
        // The task never fails, so its only outcome is cancellation.
        drop((&mut self.0).await);
    }
}

impl Drop for SolverHandle {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub fn serve<H, F>(listener: TcpListener, handle_connection: H) -> SolverHandle
where
    H: Fn(TcpStream) -> F + Send + 'static,
    F: Future<Output = ()> + Send + 'static,
{
    SolverHandle(tokio::spawn(async move {
        let connections = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        loop {
            // The semaphore is never closed, so this always yields a permit.
            let permit = Arc::clone(&connections).acquire_owned().await;
            match listener.accept().await {
                Ok((stream, address)) => {
                    let connection =
                        handle_connection(stream).instrument(debug_span!("connection", %address));
                    tokio::spawn(async move {
                        drop(time::timeout(CONNECTION_TIMEOUT, connection).await);
                        drop(permit);
                    });
                }
                // A failed accept is usually transient (the process is out of file
                // descriptors, say). Ending the task would fail every later
                // challenge, so back off rather than spin, and keep listening.
                Err(error) => {
                    warn!(%error, "failed to accept a connection");
                    time::sleep(ACCEPT_BACKOFF).await;
                }
            }
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::{CONNECTION_TIMEOUT, MAX_CONNECTIONS, serve};
    use std::{
        future,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };
    use tokio::{
        io::AsyncReadExt,
        net::{TcpListener, TcpStream},
        time,
    };

    /// Whether `served` reaches `expected` within a second.
    async fn reaches(served: &AtomicUsize, expected: usize) -> bool {
        let reached = async {
            while served.load(Ordering::SeqCst) != expected {
                time::sleep(Duration::from_millis(5)).await;
            }
        };
        time::timeout(Duration::from_secs(1), reached).await.is_ok()
    }

    #[tokio::test]
    async fn connections_beyond_the_limit_wait_for_a_free_slot() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let served = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&served);
        // Each connection is held until its client hangs up.
        let _handle = serve(listener, move |mut stream| {
            count.fetch_add(1, Ordering::SeqCst);
            async move { drop(stream.read_u8().await) }
        });

        let mut clients = Vec::new();
        for _ in 0..=MAX_CONNECTIONS {
            clients.push(TcpStream::connect(address).await.unwrap());
        }
        assert!(reaches(&served, MAX_CONNECTIONS).await);
        assert!(!reaches(&served, MAX_CONNECTIONS + 1).await);

        drop(clients.remove(0));
        assert!(reaches(&served, MAX_CONNECTIONS + 1).await);
    }

    #[tokio::test(start_paused = true)]
    async fn a_connection_that_takes_too_long_is_closed() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let _handle = serve(listener, |stream| async {
            future::pending::<()>().await;
            drop(stream);
        });

        // Paused time moves on by itself once nothing else is left to do.
        let started = time::Instant::now();
        let mut client = TcpStream::connect(address).await.unwrap();
        let received = client.read_to_end(&mut Vec::new()).await.unwrap();

        assert_eq!(received, 0);
        assert!(started.elapsed() >= CONNECTION_TIMEOUT);
    }

    #[tokio::test]
    async fn stop_frees_the_port() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();

        serve(listener, |_| async {}).stop().await;

        TcpListener::bind(address).await.unwrap();
    }

    #[tokio::test]
    async fn dropping_the_handle_stops_the_listener() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();

        drop(serve(listener, |_| async {}));

        time::timeout(Duration::from_secs(5), async {
            while TcpStream::connect(address).await.is_ok() {}
        })
        .await
        .expect("the listener should close once its handle is dropped");
    }
}
