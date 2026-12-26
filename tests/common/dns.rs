//! A DNS server on localhost. The solver's unit tests use it too.

use hickory_resolver::proto::{
    op::{Message, ResponseCode},
    rr::{Name, RData, Record, rdata::CNAME},
};
use std::net::SocketAddr;
use tokio::net::UdpSocket;

/// Answers each query with what `answer` makes of it.
pub async fn serve(
    answer: impl Fn(&Message) -> Result<Vec<Record>, ResponseCode> + Send + 'static,
) -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();

    tokio::spawn(async move {
        let mut buffer = [0; 512];
        while let Ok((length, peer)) = socket.recv_from(&mut buffer).await {
            let query = Message::from_vec(&buffer[..length]).unwrap();
            let mut response = Message::response(query.metadata.id, query.metadata.op_code);
            match answer(&query) {
                Ok(records) => response.answers = records,
                Err(code) => response.metadata.response_code = code,
            }
            response.queries = query.queries;
            socket
                .send_to(&response.to_vec().unwrap(), peer)
                .await
                .unwrap();
        }
    });

    address
}

/// Has CNAMEs and nothing else: `target` gives the one at a name.
pub async fn cnames(target: impl Fn(&str) -> Option<String> + Send + 'static) -> SocketAddr {
    serve(move |query| {
        let name = query.queries[0].name();
        let cname = target(&name.to_ascii()).map(|target| {
            let target = Name::from_ascii(target).unwrap();
            Record::from_rdata(name.clone(), 60, RData::CNAME(CNAME(target)))
        });
        Ok(cname.into_iter().collect())
    })
    .await
}
