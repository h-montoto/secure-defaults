/* global qrcode */
( function () {
	'use strict';

	// Drawn in the browser: the secret must never be sent to an external QR service.
	document.querySelectorAll( '.secure-defaults-2fa-qr' ).forEach( function ( container ) {
		var qr = qrcode( 0, 'M' );
		qr.addData( container.dataset.uri );
		qr.make();
		container.innerHTML = qr.createSvgTag( { cellSize: 4, margin: 16, scalable: true } );
	} );
}() );
